"""Run SigmaFin's KQL against the Kusto emulator and record the results.

Loads every positive, negative and known-gap sample into tables in the Azure Data Explorer Kusto emulator, runs the
generated KQL (scripts/build_kql.py) and the hand-written KQL (docs/handwritten/) against them, and writes a results
table. Exit code 1 if any result differs from what is expected, including a query the engine rejects.

CI runs this against the emulator as a service container. To run it locally (x86_64 only, about 4 GB of memory):

    docker run -d --name kusto -e ACCEPT_EULA=Y -m 4G -p 8080:8080 \\
      mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
    python scripts/run_kql_lab.py

Settings come from environment variables:

    KUSTO_URL  default http://localhost:8080. The emulator has no authentication.

How each test is isolated: before every query, the tables the query names are emptied and filled with one sample's
events. Queries run one at a time, so a query only ever sees one sample.

Table schemas: column names come from every sample event and from every field the rules read, so a query never fails
only because a sample left a column out. Column types follow the real tables where they exist: SigninLogs columns
are strings, as in Microsoft Sentinel, including ResultType. The ERP tables use the types in docs/erp-log-schema.md.
OfficeActivity uses flattened Parameters.<Name> columns, the assumption in docs/m365-fields.md. The Sigma timestamp
becomes TimeGenerated.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

import sigmafin_lib as lib

RESULTS_FILE = lib.ROOT / "docs" / "kql-results.md"
HAND_DIR = lib.ROOT / "docs" / "handwritten"
KUSTO_PIPELINE = lib.ROOT / "pipelines" / "sigmafin_kusto.yml"
LAB_DB = "sigmafin_lab"
TIME_COLUMN = "TimeGenerated"

# Known differences between a KQL query and the Sigma rule. They do not fail the run, and the table shows whether
# each one still happens. Key: (rule, "generated" or "hand-written", sample stem). Empty until a run shows one.
KNOWN_DIFFERENCES: dict[tuple[str, str, str], str] = {}


@dataclass
class Case:
    rule: str
    origin: str
    kql_path: Path
    sample: Path
    kind: str
    events: list[dict[str, Any]]

    @property
    def expect_match(self) -> bool:
        return self.kind == "positive"

    @property
    def known_difference(self) -> str | None:
        return KNOWN_DIFFERENCES.get((self.rule, self.origin, self.sample.stem))


def logsource_tables(path: Path = KUSTO_PIPELINE) -> dict[tuple[str, str], str]:
    """Read (product, service) -> table from the Kusto pipeline, so the lab uses the same names as the KQL."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    out = {}
    for t in data["transformations"]:
        if t.get("type") == "set_state" and t.get("key") == "query_table":
            for rc in t.get("rule_conditions", []):
                if rc.get("type") == "logsource":
                    out[(rc["product"], rc["service"])] = t["val"]
    return out


def _kql_type(values: list[Any]) -> str:
    present = [v for v in values if v is not None]
    if not present:
        return "string"
    if all(isinstance(v, bool) for v in present):
        return "bool"
    if all(isinstance(v, int) and not isinstance(v, bool) for v in present):
        return "long"
    if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in present):
        return "real"
    if all(isinstance(v, (list, dict)) for v in present):
        return "dynamic"
    return "string"


def build_schemas(tables: dict[tuple[str, str], str]) -> dict[str, dict[str, str]]:
    """Column name -> KQL type for every lab table."""
    seen: dict[str, dict[str, list[Any]]] = {t: {} for t in tables.values()}
    for path in sorted(lib.TESTS_DIR.rglob("*.json")):
        if "sap_pipeline" in path.parts:
            continue
        for event in lib.load_events(path):
            table = tables[lib.event_logsource(event)]
            for key, value in event.items():
                if key != lib.TIMESTAMP_FIELD:
                    seen[table].setdefault(key, []).append(value)
    docs = lib.load_rule_docs()
    index = lib.index_docs(docs)
    for doc in docs:
        if doc.is_correlation:
            continue
        ls = doc.data.get("logsource", {})
        table = tables.get((ls.get("product"), ls.get("service")))
        if table:
            for field in lib.rule_fields(doc, index) - {lib.TIMESTAMP_FIELD}:
                seen[table].setdefault(field, [])
    schemas = {}
    for table, cols in seen.items():
        schema = {TIME_COLUMN: "datetime"}
        for name in sorted(cols):
            schema[name] = _kql_type(cols[name])
        if table == "SigninLogs":  # every SigninLogs column SigmaFin uses is a string in Sentinel
            schema.update({c: "string" for c in schema if c != TIME_COLUMN})
        schemas[table] = schema
    return schemas


def _ident(name: str) -> str:
    return f"['{name}']"


def _literal(value: Any, kql_type: str) -> str:
    if kql_type == "datetime":
        return f"datetime({value})" if value else "datetime(null)"
    if value is None:
        return '""' if kql_type == "string" else f"{kql_type}(null)"
    if kql_type == "bool":
        return "true" if value else "false"
    if kql_type in ("long", "real"):
        return repr(value)
    if kql_type == "dynamic":
        return f"dynamic({json.dumps(value)})"
    text = value if isinstance(value, str) else json.dumps(value)
    return json.dumps(text, ensure_ascii=False)


def datatable(schema: dict[str, str], events: list[dict[str, Any]]) -> str:
    cols = ", ".join(f"{_ident(c)}:{t}" for c, t in schema.items())
    values = []
    for e in events:
        for col, kql_type in schema.items():
            raw = e.get(lib.TIMESTAMP_FIELD) if col == TIME_COLUMN else e.get(col)
            values.append(_literal(raw, kql_type))
    return f"datatable({cols}) [{', '.join(values)}]"


def tables_in(query: str, schemas: dict[str, dict[str, str]]) -> list[str]:
    return [t for t in schemas if re.search(rf"(?<![\w']){re.escape(t)}(?![\w'])", query)]


def collect_cases(kql_dir: Path) -> list[Case]:
    docs = lib.load_rule_docs()
    support = set(lib.load_policy().get("support_rules", []))
    cases = []
    for doc in docs:
        if doc.name in support:
            continue
        samples = [(k, p) for k in ("positive", "negative") for p in lib.sample_files(doc.theme, doc.name, k)]
        samples += [("known_gap", p) for p in sorted((lib.TESTS_DIR / "known_gaps" / doc.name).glob("*.json"))]
        queries = []
        generated = kql_dir / doc.theme / f"{doc.name}.kql"
        if generated.exists():
            queries.append(("generated", generated))
        hand = HAND_DIR / f"{doc.name}.kql"
        if hand.exists():
            queries.append(("hand-written", hand))
        for origin, path in queries:
            for kind, sample in samples:
                cases.append(Case(doc.name, origin, path, sample, kind, lib.load_events(sample)))
    return cases


class KustoError(RuntimeError):
    pass


def _error_text(err: Any) -> str:
    """Join every message in a Kusto error, including nested inner errors. The top level is often only
    "Request is invalid"; the semantic reason sits further down."""
    found: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key in ("@message", "message"):
                text = node.get(key)
                if isinstance(text, str) and text.strip() and text.strip() not in found:
                    found.append(text.strip())
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(err)
    return " / ".join(m.split("\n")[0] for m in found)


class Kusto:
    def __init__(self, url: str):
        import requests

        self.url = url.rstrip("/")
        self.s = requests.Session()
        self.db = "NetDefaultDB"

    def _post(self, endpoint: str, csl: str, db: str | None = None) -> dict:
        r = self.s.post(f"{self.url}/v1/rest/{endpoint}", json={"db": db or self.db, "csl": csl}, timeout=120)
        if r.status_code != 200:
            try:
                msg = _error_text(r.json().get("error", {})) or r.text
            except ValueError:
                msg = r.text
            raise KustoError(f"HTTP {r.status_code}: {msg}")
        return r.json()

    def mgmt(self, csl: str) -> dict:
        return self._post("mgmt", csl)

    def query(self, csl: str) -> list[list[Any]]:
        return self._post("query", csl)["Tables"][0]["Rows"]

    def wait_ready(self, timeout: int = 900) -> None:
        import requests

        deadline = time.time() + timeout
        while True:
            try:
                self._post("mgmt", ".show version")
                return
            except (requests.exceptions.RequestException, KustoError) as exc:
                if time.time() >= deadline:
                    raise KustoError(f"Kusto emulator at {self.url} not ready after {timeout}s: {exc}")
                print("Waiting for the Kusto emulator to start...")
                time.sleep(10)

    def version(self) -> str:
        table = self.mgmt(".show version")["Tables"][0]
        row = dict(zip([c["ColumnName"] for c in table["Columns"]], table["Rows"][0]))
        return str(row.get("BuildVersion") or row.get("ProductVersion") or row)

    def use_lab_database(self) -> None:
        """Use a volatile lab database. Fall back to the emulator's default database if that is refused."""
        try:
            self._post("mgmt", f".create database {LAB_DB} volatile", db="NetDefaultDB")
            self.db = LAB_DB
        except KustoError as exc:
            if "already exists" in str(exc).lower():
                self.db = LAB_DB
            else:
                print(f"Could not create a volatile database ({exc}); using NetDefaultDB")


def run(kusto: Kusto, cases: list[Case], schemas: dict[str, dict[str, str]]) -> dict[int, tuple[bool | None, str]]:
    for table, schema in schemas.items():
        cols = ", ".join(f"{_ident(c)}:{t}" for c, t in schema.items())
        kusto.mgmt(f".drop table {table} ifexists")
        kusto.mgmt(f".create table {table} ({cols})")
    outcomes: dict[int, tuple[bool | None, str]] = {}
    for i, c in enumerate(cases):
        query = c.kql_path.read_text(encoding="utf-8")
        try:
            for table in tables_in(query, schemas):
                kusto.mgmt(f".clear table {table} data")
                rows = [e for e in c.events if lib.TIMESTAMP_FIELD in e and schemas_table(e) == table]
                if rows:
                    kusto.mgmt(f".set-or-append {table} <| {datatable(schemas[table], rows)}")
            outcomes[i] = (len(kusto.query(query)) > 0, "")
        except KustoError as exc:
            outcomes[i] = (None, str(exc))
    return outcomes


_TABLES = logsource_tables()


def schemas_table(event: dict[str, Any]) -> str:
    return _TABLES[lib.event_logsource(event)]


def render(cases, outcomes, version) -> tuple[str, int]:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows, unexpected = [], 0
    for i, c in sorted(enumerate(cases), key=lambda ic: (ic[1].rule, ic[1].origin, ic[1].kind, ic[1].sample.stem)):
        got, err = outcomes[i]
        if got is None:
            result, shown = "**ERROR**", "error: " + err.replace("|", "\\|").replace("\n", " ")[:200]
            unexpected += 1
        else:
            shown = "match" if got else "no match"
            if c.known_difference and got != c.expect_match:
                result = f"known difference ({c.known_difference})"
            elif c.known_difference:
                result = "pass, known difference not seen: update KNOWN_DIFFERENCES"
            elif got == c.expect_match:
                result = "pass"
            else:
                result = "**FAIL**"
                unexpected += 1
        rows.append(f"| `{c.rule}` | {c.origin} | `{c.sample.stem}` | {c.kind} | "
                    f"{'match' if c.expect_match else 'no match'} | {shown} | {result} |")
    head = [
        "# KQL lab results", "",
        "Generated by `scripts/run_kql_lab.py` against the Azure Data Explorer Kusto emulator. Do not edit by hand.", "",
        f"- Kusto engine version: {version}",
        f"- Run: {now}",
        f"- Cases: {len(cases)}, unexpected results: {unexpected}", "",
        "Each sample was loaded into emulator tables and the query was run unchanged. Table schemas follow the real "
        "tables where they exist (see the script docstring). Samples are synthetic. The emulator runs the same query "
        "engine as Azure Data Explorer, but it is not a Sentinel workspace.", "",
        "Expected: positive samples match, negative samples do not, known-gap samples do not.", "",
        "| Rule | Query | Sample | Kind | Expected | Kusto | Result |", "|---|---|---|---|---|---|---|",
    ]
    return "\n".join(head + rows) + "\n", unexpected


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=RESULTS_FILE)
    args = parser.parse_args(argv)

    import build_kql

    kql_dir = Path(tempfile.mkdtemp(prefix="sigmafin_kql_"))
    if build_kql.main(["--out", str(kql_dir)]) != 0:
        print("build_kql.py failed; fix the conversion first")
        return 1

    cases = collect_cases(kql_dir)
    schemas = build_schemas(_TABLES)
    kusto = Kusto(os.environ.get("KUSTO_URL", "http://localhost:8080"))
    try:
        kusto.wait_ready()
        version = kusto.version()
        kusto.use_lab_database()
        print(f"Kusto {version}, database {kusto.db}, {len(cases)} cases")
        outcomes = run(kusto, cases, schemas)
    except KustoError as exc:
        print(exc)
        return 2

    text, unexpected = render(cases, outcomes, version)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    for i, c in enumerate(cases):
        got, err = outcomes[i]
        if got is None:
            print(f"ERROR {c.rule} ({c.origin}) {c.kind}/{c.sample.stem}: {err[:300]}")
        elif got != c.expect_match and not c.known_difference:
            print(f"FAIL {c.rule} ({c.origin}) {c.kind}/{c.sample.stem}: "
                  f"expected {'match' if c.expect_match else 'no match'}, got {'match' if got else 'no match'}")
    print(f"{len(cases) - unexpected}/{len(cases)} as expected. Wrote {args.out}")
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())

"""Run SigmaFin's SPL against a real Splunk instance and record the results.

Sends every positive, negative and known-gap sample to a lab index through HTTP Event Collector (HEC), runs the
generated SPL (build/spl/) and the hand-written SPL (docs/handwritten/) against them through the Splunk REST API, and
writes docs/splunk-results.md. Exit code 1 if any result differs from what is expected.

This is a manual lab check, not a CI gate. It is meant for a throwaway local Splunk, for example:

    docker run -d --name splunk -p 8000:8000 -p 8088:8088 -p 8089:8089 \\
      -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \\
      -e SPLUNK_PASSWORD='<password>' splunk/splunk:latest

    SPLUNK_PASSWORD='<password>' python scripts/run_splunk_lab.py

Settings come from environment variables:

    SPLUNK_URL        management API, default https://localhost:8089
    SPLUNK_HEC_URL    HEC endpoint, default https://localhost:8088
    SPLUNK_USER       default admin
    SPLUNK_PASSWORD   required
    SPLUNK_HEC_TOKEN  optional. If unset, the script creates a token named sigmafin_lab. Either way it turns HEC
                      on, waits for HEC's health check, and prints HEC diagnostics if sending fails.
    SPLUNK_VERIFY_TLS set to 1 to verify certificates. Off by default because the lab uses a self-signed one.

How each test is isolated: every event gets a unique sigmafin_case field, and the script adds
index="sigmafin_lab" sigmafin_case="<case>" in front of every sourcetype= term in the query. That is the only change
made to the SPL. It narrows each base search (including multisearch and join subsearches) to one sample's events and
does not touch the correlation, bin, stats or where logic.

Each event's sourcetype comes from the rule's logsource through pipelines/sigmafin_splunk.yml. For correlation
samples, which mix two logsources, it is picked from the event shape (see sourcetype_for_event).
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

import sigmafin_lib as lib

INDEX = "sigmafin_lab"
HEC_TOKEN_NAME = "sigmafin_lab"
RESULTS_FILE = lib.ROOT / "docs" / "splunk-results.md"
SPL_DIR = lib.ROOT / "build" / "spl"
HAND_DIR = lib.ROOT / "docs" / "handwritten"
SPLUNK_PIPELINE = lib.ROOT / "pipelines" / "sigmafin_splunk.yml"

# Known differences between the generated SPL and the Sigma rule, recorded in docs/splunk-expectations.md. They do
# not fail the run, and the table shows whether each one still happens. The hand-written SPL for the same rule is
# expected to pass every sample.
SOD = "erp_vendor_created_and_payment_approved_by_same_user"
KNOWN_DIFFERENCES = {
    (SOD, "generated", "straddles_30d_bin_boundary"): "30 day bin edge",
    (SOD, "generated", "same_user_approves_inside_window_with_noise"): "30 day bin edge",
    (SOD, "generated", "same_user_different_case"): "user compared case-sensitively",
}

SOURCETYPE_RE = re.compile(r'(?<![\w.])sourcetype="')


@dataclass
class Case:
    case_id: str
    rule: str
    origin: str  # generated or hand-written
    spl_path: Path
    sample: Path
    kind: str  # positive, negative or known_gap
    events: list[dict[str, Any]]

    @property
    def expect_match(self) -> bool:
        return self.kind == "positive"

    @property
    def known_difference(self) -> str | None:
        return KNOWN_DIFFERENCES.get((self.rule, self.origin, self.sample.stem))


def logsource_sourcetypes(path: Path = SPLUNK_PIPELINE) -> dict[tuple[str, str], str]:
    """Read (product, service) -> sourcetype from the Splunk pipeline, so the lab uses the same names as the SPL."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    out = {}
    for t in data["transformations"]:
        st = t.get("conditions", {}).get("sourcetype")
        for rc in t.get("rule_conditions", []):
            if st and rc.get("type") == "logsource":
                out[(rc["product"], rc["service"])] = st
    return out


def sourcetype_for_event(event: dict[str, Any], st: dict[tuple[str, str], str]) -> str:
    if "Operation" in event:
        return st[("m365", "audit")]
    if "UserPrincipalName" in event:
        return st[("azure", "signinlogs")]
    action = str(event.get("action", ""))
    if action.startswith("payment"):
        return st[("erp", "payments")]
    if action.startswith("vendor"):
        return st[("erp", "vendor_master")]
    if action.startswith(("role_", "emergency_access")):
        return st[("erp", "user_admin")]
    raise lib.SampleError(f"cannot pick a sourcetype for event {event.get('event_id', event)}")


def scope_spl(spl: str, case_id: str) -> str:
    """Strip comment lines, then narrow every base search to the lab index and one case."""
    body = "\n".join(line for line in spl.splitlines() if not line.lstrip().startswith("#")).strip()
    scoped, n = SOURCETYPE_RE.subn(f'index="{INDEX}" sigmafin_case="{case_id}" sourcetype="', body)
    if n == 0:
        raise ValueError("query has no sourcetype= term to scope")
    return scoped if scoped.startswith("|") else f"search {scoped}"


def query_files(rule: str, theme: str) -> list[tuple[str, Path]]:
    out = []
    generated = SPL_DIR / theme / f"{rule}.spl"
    if generated.exists():
        out.append(("generated", generated))
    hand = HAND_DIR / f"{rule}.spl"
    if hand.exists():
        out.append(("hand-written", hand))
    return out


def collect_cases(run_id: str) -> list[Case]:
    docs = lib.load_rule_docs()
    support = set(lib.load_policy().get("support_rules", []))
    cases: list[Case] = []
    for doc in docs:
        if doc.name in support:
            continue
        samples = [(k, p) for k in ("positive", "negative") for p in lib.sample_files(doc.theme, doc.name, k)]
        samples += [("known_gap", p) for p in sorted((lib.TESTS_DIR / "known_gaps" / doc.name).glob("*.json"))]
        for origin, spl_path in query_files(doc.name, doc.theme):
            for kind, sample in samples:
                cases.append(Case(f"{run_id}-{len(cases):04d}", doc.name, origin, spl_path, sample, kind,
                                  lib.load_events(sample)))
    return cases


def epoch(ts: str) -> float:
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


class Splunk:
    def __init__(self, url, hec_url, user, password, token, verify):
        import requests
        import urllib3

        if not verify:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.url, self.hec_url, self.token = url.rstrip("/"), hec_url.rstrip("/"), token
        self.s = requests.Session()
        self.s.auth = (user, password)
        self.s.verify = verify
        # HEC gets its own session with no login. A session-level login would replace the "Splunk <token>"
        # Authorization header, and HEC would answer 403 "Invalid token".
        self.hec = requests.Session()
        self.hec.verify = verify

    def _req(self, method, path, ok=(200, 201), **kw):
        r = self.s.request(method, f"{self.url}{path}", params={"output_mode": "json", "count": "0"}, timeout=120,
                           **kw)
        if r.status_code not in ok:
            raise RuntimeError(f"{method} {path}: HTTP {r.status_code}: {r.text[:300]}")
        return r

    def version(self) -> str:
        return self._req("GET", "/services/server/info").json()["entry"][0]["content"]["version"]

    def ensure_index(self):
        r = self._req("GET", f"/services/data/indexes/{INDEX}", ok=(200, 404))
        if r.status_code == 404:
            self._req("POST", "/services/data/indexes", data={"name": INDEX})

    def ensure_json_sourcetypes(self, sourcetypes):
        """Search-time JSON extraction, so dotted keys like Parameters.ForwardTo become fields."""
        for st in sourcetypes:
            path = f"/servicesNS/nobody/search/configs/conf-props/{st.replace(':', '%3A')}"
            if self._req("GET", path, ok=(200, 404)).status_code == 404:
                self._req("POST", "/servicesNS/nobody/search/configs/conf-props", data={"name": st, "KV_MODE": "json"})
            else:
                self._req("POST", path, data={"KV_MODE": "json"})

    HEC_BASE = "/servicesNS/nobody/splunk_httpinput/data/inputs/http"

    def ensure_hec(self, timeout: int = 300):
        """Turn HEC on, get a token, and wait until the HEC port answers its health check."""
        self._req("POST", f"{self.HEC_BASE}/http/enable", ok=(200, 201, 404, 409))
        self._req("POST", f"{self.HEC_BASE}/http", data={"disabled": "0"}, ok=(200, 201, 404, 409))
        if not self.token:
            r = self._req("GET", f"{self.HEC_BASE}/{HEC_TOKEN_NAME}", ok=(200, 404))
            if r.status_code == 404:
                r = self._req("POST", self.HEC_BASE, data={"name": HEC_TOKEN_NAME, "index": INDEX, "indexes": INDEX})
            self.token = r.json()["entry"][0]["content"]["token"]
        self._req("POST", f"{self.HEC_BASE}/_reload", ok=(200, 201, 404))

        import requests

        host = self.hec_url.split("://", 1)[-1]
        deadline = time.time() + timeout
        while True:
            for url in (f"https://{host}", f"http://{host}"):
                try:
                    r = self.hec.get(f"{url}/services/collector/health", timeout=10)
                except requests.exceptions.RequestException:
                    continue
                if r.status_code == 200:
                    if url != self.hec_url:
                        print(f"HEC answers on {url}, using that")
                    self.hec_url = url
                    return
            if time.time() >= deadline:
                self.hec_diagnostics()
                raise RuntimeError(f"HEC at {host} did not pass its health check after {timeout}s")
            print("Waiting for HEC (port 8088) to come up...")
            time.sleep(10)

    def hec_diagnostics(self):
        """Print HEC settings and whether our token is registered, without printing any token value."""
        try:
            g = self._req("GET", f"{self.HEC_BASE}/http", ok=(200, 404))
            if g.status_code == 200:
                c = g.json()["entry"][0]["content"]
                print(f"HEC global: disabled={c.get('disabled')} enableSSL={c.get('enableSSL')} port={c.get('port')}")
            entries = self._req("GET", "/servicesNS/-/-/data/inputs/http").json().get("entry", [])
        except Exception as exc:  # diagnostics must not hide the real error
            print(f"HEC diagnostics failed: {exc}")
            return
        found = False
        for e in entries:
            c = e["content"]
            ours = c.get("token") == self.token
            found = found or ours
            print(f"HEC token {e['name']}: disabled={c.get('disabled')} index={c.get('index')} "
                  f"indexes={c.get('indexes')} app={e.get('acl', {}).get('app')}{'  <- the token this run uses' if ours else ''}")
        if not found:
            print("The token this run uses is not registered in Splunk.")

    def send(self, cases, sourcetypes):
        import json

        batch = []
        for c in cases:
            for e in c.events:
                event = dict(e, sigmafin_case=c.case_id)
                batch.append(json.dumps({"time": epoch(e["timestamp"]), "index": INDEX,
                                         "sourcetype": sourcetype_for_event(e, sourcetypes), "event": event}))
        # HEC can answer 403 "Invalid token" or 503 for a short while after a token is created or HEC is turned on.
        deadline = time.time() + 90
        while True:
            r = self.hec.post(f"{self.hec_url}/services/collector/event", data="\n".join(batch),
                              headers={"Authorization": f"Splunk {self.token}"}, timeout=120)
            if r.status_code == 200:
                return len(batch)
            if r.status_code in (403, 503) and time.time() < deadline:
                print(f"HEC not ready (HTTP {r.status_code}), retrying...")
                time.sleep(5)
                continue
            self.hec_diagnostics()
            raise RuntimeError(f"HEC: HTTP {r.status_code}: {r.text[:300]}")

    def wait_ready(self, timeout: int = 300) -> str:
        """Return the Splunk version once the management API answers. A starting container drops connections."""
        import requests

        deadline = time.time() + timeout
        while True:
            try:
                return self.version()
            except requests.exceptions.RequestException as exc:
                if time.time() >= deadline:
                    raise RuntimeError(f"Splunk management API at {self.url} not ready after {timeout}s: {exc}")
                print("Waiting for Splunk to start...")
                time.sleep(10)

    def search(self, spl: str) -> list[dict]:
        r = self._req("POST", "/services/search/jobs",
                      data={"search": spl, "exec_mode": "oneshot", "earliest_time": "0", "latest_time": "2147483647",
                            "count": "0", "output_mode": "json"})
        return r.json().get("results", [])

    def wait_indexed(self, run_id: str, expected: int, timeout: int = 180):
        spl = f'search index="{INDEX}" sigmafin_case="{run_id}-*" | stats count'
        deadline = time.time() + timeout
        while time.time() < deadline:
            rows = self.search(spl)
            got = int(rows[0]["count"]) if rows else 0
            if got >= expected:
                return
            time.sleep(3)
        raise RuntimeError(f"only {got} of {expected} events searchable after {timeout}s")


def render(cases, outcomes, version, run_id) -> str:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    unexpected = sum(1 for c in cases if outcomes[c.case_id] != c.expect_match and not c.known_difference)
    lines = [
        "# Splunk lab results", "",
        "Generated by `scripts/run_splunk_lab.py`. Do not edit by hand. Re-run the script to update it.", "",
        f"- Splunk version: {version}",
        f"- Run: {now}, run id `{run_id}`",
        f"- Cases: {len(cases)}, unexpected results: {unexpected}", "",
        "Each sample was sent to a local Splunk through HEC and the query was run with the REST API. The only change "
        "to each query is `index=\"sigmafin_lab\" sigmafin_case=\"<case>\"` added before every `sourcetype=` term, "
        "so a query sees one sample's events. Samples are synthetic.", "",
        "Expected: positive samples match, negative samples do not, known-gap samples do not (the gap is "
        "documented in `tests/known_gaps/`). Known differences of the generated SPL are explained in "
        "`docs/splunk-expectations.md`.", "",
        "| Rule | Query | Sample | Kind | Expected | Splunk | Result |", "|---|---|---|---|---|---|---|",
    ]
    for c in sorted(cases, key=lambda c: (c.rule, c.origin, c.kind, c.sample.stem)):
        got = outcomes[c.case_id]
        if c.known_difference and got != c.expect_match:
            result = f"known difference ({c.known_difference})"
        elif c.known_difference:
            result = "pass, known difference not seen: update docs/splunk-expectations.md"
        elif got == c.expect_match:
            result = "pass"
        else:
            result = "**FAIL**"
        lines.append(f"| `{c.rule}` | {c.origin} | `{c.sample.stem}` | {c.kind} | "
                     f"{'match' if c.expect_match else 'no match'} | {'match' if got else 'no match'} | {result} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=RESULTS_FILE)
    args = parser.parse_args(argv)

    password = os.environ.get("SPLUNK_PASSWORD")
    if not password:
        print("Set SPLUNK_PASSWORD (and SPLUNK_URL / SPLUNK_HEC_URL if not on localhost).")
        return 2

    import build_spl

    if build_spl.main(["--out", str(SPL_DIR)]) != 0:
        print("build_spl.py failed; fix the conversion first")
        return 1

    run_id = "r" + uuid.uuid4().hex[:8]
    cases = collect_cases(run_id)
    sourcetypes = logsource_sourcetypes()
    sp = Splunk(os.environ.get("SPLUNK_URL", "https://localhost:8089"),
                os.environ.get("SPLUNK_HEC_URL", "https://localhost:8088"),
                os.environ.get("SPLUNK_USER", "admin"), password, os.environ.get("SPLUNK_HEC_TOKEN"),
                os.environ.get("SPLUNK_VERIFY_TLS") == "1")

    try:
        version = sp.wait_ready()
    except RuntimeError as exc:
        print(exc)
        print("Is the container running and healthy, with ports 8088 and 8089 published? Check: docker ps")
        return 2
    print(f"Splunk {version}, run {run_id}, {len(cases)} cases")
    sp.ensure_index()
    sp.ensure_json_sourcetypes(sorted(set(sourcetypes.values())))
    try:
        sp.ensure_hec()
        sent = sp.send(cases, sourcetypes)
    except RuntimeError as exc:
        print(exc)
        return 2
    sp.wait_indexed(run_id, sent)

    outcomes = {}
    for c in cases:
        rows = sp.search(scope_spl(c.spl_path.read_text(encoding="utf-8"), c.case_id))
        outcomes[c.case_id] = len(rows) > 0

    args.out.write_text(render(cases, outcomes, version, run_id), encoding="utf-8")
    bad = [c for c in cases if outcomes[c.case_id] != c.expect_match and not c.known_difference]
    for c in bad:
        print(f"FAIL {c.rule} ({c.origin}) {c.kind}/{c.sample.stem}: "
              f"expected {'match' if c.expect_match else 'no match'}, got {'match' if outcomes[c.case_id] else 'no match'}")
    print(f"{len(cases) - len(bad)}/{len(cases)} as expected. Wrote {args.out.relative_to(lib.ROOT)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

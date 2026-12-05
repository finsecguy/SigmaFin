"""Offline checks for scripts/run_kql_lab.py. No emulator is needed.

They prove the lab can build a table for every sample event, that every column a query names exists in the lab
schema, and that the datatable literals are well formed, so a CI failure in the KQL lab job comes from the Kusto
engine and not from the harness.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_kql  # noqa: E402
import run_kql_lab as lab  # noqa: E402


@pytest.fixture(scope="module")
def cases(tmp_path_factory):
    out = tmp_path_factory.mktemp("kql")
    assert build_kql.main(["--out", str(out)]) == 0
    return lab.collect_cases(out)


@pytest.fixture(scope="module")
def schemas():
    return lab.build_schemas(lab.logsource_tables())


def test_every_alerting_rule_with_kql_has_cases(cases):
    support = set(lab.lib.load_policy().get("support_rules", []))
    names = {d.name for d in lab.lib.load_rule_docs()} - support
    assert {c.rule for c in cases} == names


def test_every_query_names_a_lab_table(cases, schemas):
    for path in {c.kql_path for c in cases}:
        assert lab.tables_in(path.read_text(encoding="utf-8"), schemas), f"{path.name} names no lab table"


def test_bracketed_columns_exist_in_schema(cases, schemas):
    columns = {c for s in schemas.values() for c in s}
    for path in {c.kql_path for c in cases}:
        for col in re.findall(r"\['([^']+)'\]", path.read_text(encoding="utf-8")):
            assert col in columns, f"{path.name} uses ['{col}'], which no lab table has"


def test_no_broken_identifier_quotes(cases):
    for path in {c.kql_path for c in cases}:
        assert "'['" not in path.read_text(encoding="utf-8"), f"{path.name} has a mangled ['...'] identifier"


def test_every_event_lands_in_a_table(cases, schemas):
    for c in cases:
        for e in c.events:
            assert lab.schemas_table(e) in schemas


def test_signinlogs_columns_are_strings_like_sentinel(schemas):
    s = schemas["SigninLogs"]
    assert s["ResultType"] == "string"
    assert s["TimeGenerated"] == "datetime"


def test_datatable_literals():
    schema = {"TimeGenerated": "datetime", "a": "string", "b": "bool", "n": "long", "['x.y']": "string"}
    text = lab.datatable(schema, [{"timestamp": "2026-03-02T09:00:00Z", "a": 'say "hi"\\', "b": True, "n": 3}])
    assert "datetime(2026-03-02T09:00:00Z)" in text
    assert '"say \\"hi\\"\\\\"' in text
    assert "true" in text and ", 3," in text


def test_kql_identifier_quotes_handles_both_backend_forms():
    single = "x | where 'Parameters.ForwardTo' contains \"@\""
    double = "x | where ''Parameters.MoveToFolder'' contains \"Junk\""
    assert build_kql.kql_identifier_quotes(single) == "x | where ['Parameters.ForwardTo'] contains \"@\""
    assert build_kql.kql_identifier_quotes(double) == "x | where ['Parameters.MoveToFolder'] contains \"Junk\""
    assert build_kql.kql_identifier_quotes('x | where a == "it\'s"') == 'x | where a == "it\'s"'


def test_boolean_equality_uses_double_equals():
    assert build_kql.kql_bool_equality("t | where a =~ true and b =~ false") == "t | where a == true and b == false"
    assert build_kql.kql_bool_equality('t | where a =~ "true"') == 't | where a =~ "true"'


def test_generated_kql_has_no_string_comparison_on_booleans(cases):
    for path in {c.kql_path for c in cases}:
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"=~ (true|false)\b", text), f"{path.name} compares a boolean with =~"


def test_error_text_reaches_inner_messages():
    err = {"@message": "Request is invalid", "innererror": {"message": "Semantic error: '=~' on bool\nmore"}}
    assert lab._error_text(err) == "Request is invalid / Semantic error: '=~' on bool"

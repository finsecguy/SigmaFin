"""Offline checks for scripts/run_splunk_lab.py. No Splunk is needed.

They prove the lab script can scope every query and pick a sourcetype for every sample event, so a lab run cannot
fail halfway on a query or sample the script does not understand.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_spl  # noqa: E402
import run_splunk_lab as lab  # noqa: E402


@pytest.fixture(scope="module")
def cases(tmp_path_factory):
    out = tmp_path_factory.mktemp("spl")
    assert build_spl.main(["--out", str(out)]) == 0
    lab.SPL_DIR = out
    return lab.collect_cases("rtest")


def test_every_alerting_rule_has_cases(cases):
    support = set(lab.lib.load_policy().get("support_rules", []))
    rules = {d.name for d in lab.lib.load_rule_docs()} - support
    assert {c.rule for c in cases} == rules


def test_every_event_gets_a_sourcetype(cases):
    st = lab.logsource_sourcetypes()
    for c in cases:
        for e in c.events:
            assert lab.sourcetype_for_event(e, st) in st.values()


def test_every_query_is_scoped_on_each_base_search(cases):
    for c in {c.spl_path: c for c in cases}.values():
        raw = c.spl_path.read_text(encoding="utf-8")
        scoped = lab.scope_spl(raw, c.case_id)
        body = "\n".join(l for l in raw.splitlines() if not l.lstrip().startswith("#"))
        assert scoped.count(f'sigmafin_case="{c.case_id}"') == body.count('sourcetype="')
        assert "#" not in scoped.splitlines()[0]
        assert scoped.startswith(("search ", "|"))


def test_scope_rejects_unscoped_query():
    with pytest.raises(ValueError):
        lab.scope_spl('index=main action="x"', "c1")

"""Umbra Platform MCP server, end to end through the SDK's in-memory client
(the real protocol, no network). Skipped where the mcp SDK is not installed
(the tool's environment); runs in the platform's own .venv."""
import asyncio
from datetime import date, timedelta

import pytest

mcp = pytest.importorskip("mcp")
from mcp.client.client import Client  # noqa: E402

from umbra_platform.mcp_server import RateLimit, build_server  # noqa: E402


@pytest.fixture(scope="module")
def crawler_events():
    from umbra_core import infer as I
    from umbra_val import sources_synth as S
    text, _labels = S.all_sources(20261205)["crawler"]
    m = I.scan(text, "crawler")["mapping"]
    ev = I.apply_mapping(text.splitlines(), m, approval=I.mapping_hash(m))["events"]
    first = date.fromisoformat(S._day(S.TEST_DAYS[0])) - timedelta(days=30)
    return ev, (first - timedelta(days=first.weekday())).isoformat()


def _call(srv, steps):
    async def go():
        out = []
        async with Client(srv) as c:
            for name, args in steps:
                out.append(await (c.list_tools() if name == "__list__" else c.call_tool(name, args)))
        return out
    return asyncio.run(go())


def test_tools_and_annotations_no_approve_tool():
    (tools,) = _call(build_server(), [("__list__", None)])
    by = {t.name: t for t in tools.tools}
    assert set(by) == {"list_packs", "onboard_source", "run_detection", "get_case", "get_manifest", "propose_action"}
    assert not any("approve" in n or "threshold" in n or "score" in n for n in by)
    for n in ("list_packs", "onboard_source", "run_detection", "get_case", "get_manifest"):
        assert by[n].annotations.read_only_hint is True
    assert by["propose_action"].annotations.destructive_hint is False


def test_run_case_manifest_and_pending_proposal(crawler_events):
    ev, base = crawler_events
    srv = build_server()
    (r1, r2) = _call(srv, [("run_detection", {"packs": ["security"], "events": ev, "base_date": base})] * 2)
    s1, s2 = r1.structured_content, r2.structured_content
    assert not r1.is_error and s1["run_id"] == s2["run_id"]           # deterministic handle
    assert s1["cases"], "the crawler source has attack cases"
    case = s1["cases"][0]
    (cr, mr) = _call(srv, [("get_case", {"run_id": s1["run_id"], "case_id": case["case_id"]}),
                           ("get_manifest", {"run_id": s1["run_id"]})])
    full = cr.structured_content["case"]
    assert full["verdict"]["auto_clear"] in ("disabled", "not_attempted") and cr.structured_content["findings"]
    assert mr.structured_content["output_sha256"].startswith(s1["run_id"])
    action = full["proposed_actions"][0]["action_id"]
    (p1, p2, bad) = _call(srv, [("propose_action", {"run_id": s1["run_id"], "case_id": case["case_id"],
                                                    "action_id": action})] * 2 +
                          [("propose_action", {"run_id": s1["run_id"], "case_id": case["case_id"],
                                               "action_id": "wipe_host"})])
    assert p1.structured_content["status"] == "pending_approval"
    assert p1.structured_content["proposal_id"] == p2.structured_content["proposal_id"]
    assert bad.is_error


def test_bad_inputs_are_refused():
    srv = build_server()
    (a, b) = _call(srv, [("get_case", {"run_id": "not-a-handle", "case_id": "x"}),
                         ("run_detection", {"packs": ["security"], "events": [], "base_date": "Dec 1"})])
    assert a.is_error and b.is_error


def test_rate_limit_never_changes_results_only_refuses():
    t = [0.0]
    rl = RateLimit(n=2, clock=lambda: t[0])
    rl.check(); rl.check()
    with pytest.raises(ValueError):
        rl.check()
    t[0] = 61.0
    rl.check()


def test_mcp_runs_the_reliability_pack():
    from platform_bench.reliability_world import generate
    rows = generate(20261224)[0]
    (r,) = _call(build_server(), [("run_detection", {"packs": ["reliability"], "events": [],
                                                     "base_date": "2026-11-02", "metrics_rows": rows})])
    s = r.structured_content
    assert not r.is_error and s["engines_run"] == ["reliability"]
    assert len(s["cases"]) == 14 and all(c["engine"] == "reliability" for c in s["cases"])
    # P-ALERTECON: the caller gets the capped, deduplicated alert queue
    assert s["alerts"] and len(s["alerts"]) <= len(s["cases"])
    assert {c for a in s["alerts"] for c in a["case_ids"]} <= {c["case_id"] for c in s["cases"]}
    assert s["alert_summary"]["max_non_malicious_per_day"] <= 10

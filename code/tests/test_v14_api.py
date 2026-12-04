"""v14 public API: schemas, adapters, response selection, LLM seam.

Invariants, not tuned numbers."""
import dataclasses

import pytest

from umbra_core import api, schemas
from umbra_core.adapters import (AbstainingLLM, DryRunExecutor, InMemoryCaseSink,
                                 LLMRequest, LLMResponse, RecordReplayLLM)
from umbra_core.response import STANDING_PRE_APPROVALS, propose_actions, select_playbooks
from umbra_core.schemas import EntityRef

RANK = {"benign_explained": 0, "needs_human": 1, "suspicious": 2, "malicious": 3}


@pytest.fixture(scope="module")
def world():
    from umbra_val.config import DEFAULT
    from umbra_val.generate import generate
    _e, recs, regs = generate(DEFAULT)
    return recs, regs, DEFAULT


@pytest.fixture(scope="module")
def base(world):
    recs, regs, cfg = world
    return api.detect_records(recs, regs, cfg)


# ---------------------------------------------------------------- schemas
def test_canonical_rounds_floats_and_sorts_sets():
    a = schemas.canonical_json({"x": 0.1 + 0.2, "s": {"b", "a"}, "t": (1, 2)})
    b = schemas.canonical_json({"t": [1, 2], "s": ["a", "b"], "x": 0.3})
    assert a == b


def test_canonical_rejects_nan():
    with pytest.raises(ValueError):
        schemas.canonical_json({"x": float("nan")})


def test_content_id_is_stable_and_prefixed():
    assert schemas.content_id("c", "u1", 3) == schemas.content_id("c", "u1", 3)
    assert schemas.content_id("c", "u1", 3).startswith("c_")
    assert schemas.content_id("c", "u1", 3) != schemas.content_id("c", "u1", 4)


def test_day_date_round_trip():
    for d in (0, 1, 29, 59, 400):
        assert api.date_to_day(api.day_to_date(d)) == d


# ---------------------------------------------------------------- api
def test_api_output_is_deterministic(world, base):
    recs, regs, cfg = world
    again = api.detect_records(recs, regs, cfg)
    assert schemas.canonical_json(again) == schemas.canonical_json(base)


def test_api_cases_match_pipeline_and_validate(world, base):
    from umbra_core.pipeline import score_all
    recs, regs, cfg = world
    run = score_all(recs, regs, cfg)
    assert len(base.cases) == len(run["cases"])
    assert [(c.entity.id, c.day) for c in base.cases] == \
        [(c.user_id, c.day) for c in run["cases"]]
    sink = InMemoryCaseSink()
    for c in base.cases:
        sink.emit(c)           # raises on any invalid case
    assert len(sink.cases) == len(base.cases)


def test_every_case_finding_id_exists(base):
    ids = {f.finding_id for f in base.findings}
    for c in base.cases:
        assert set(c.finding_ids) <= ids


def test_manifest_pins_versions(base):
    m = base.manifest
    assert m.schema == schemas.SCHEMA_VERSION
    assert len(m.config_sha256) == 64 and len(m.input_sha256) == 64
    assert m.output_sha256 == schemas.content_hash(
        {"findings": base.findings, "cases": base.cases, "watchlist": base.watchlist,
         "incidents": base.incidents})   # schema 1.2.0: the hash covers the incidents
    assert "triage_verdict" in m.prompt_versions


def test_confirmed_bad_is_an_input_not_a_label(world):
    """The API never reads labels: passing labelled records or label-free
    copies gives identical output."""
    from umbra_core.records import DayRecord
    recs, regs, cfg = world
    core_fields = [f.name for f in dataclasses.fields(DayRecord)]
    stripped = [DayRecord(**{n: getattr(r, n) for n in core_fields}) for r in recs]
    a = api.detect_records(recs, regs, cfg)
    b = api.detect_records(stripped, regs, cfg)
    assert a.manifest.output_sha256 == b.manifest.output_sha256


# ---------------------------------------------------------------- response
def test_no_tier2_and_tier1_always_gated_or_standing(base):
    n_t1 = 0
    for c in base.cases:
        for a in c.proposed_actions:
            assert a.tier in (0, 1)
            assert a.idempotency_key
            if a.tier == 1:
                n_t1 += 1
                assert a.requires_approval or (
                    (a.playbook_id, a.action_id) in STANDING_PRE_APPROVALS
                    and a.approval_basis == "standing_pre_approval")
    assert n_t1 > 0, "vacuous: no tier 1 action proposed on the scored world"


def test_every_case_gets_p0_first(base):
    for c in base.cases:
        assert c.proposed_actions[0].playbook_id == "P0"


def test_benign_verdict_gets_p0_only():
    from types import SimpleNamespace as NS
    f = NS(detector_id="rule_lsass_tool", tactic="Credential Access", technique="T1003")
    assert select_playbooks([f], {"proc_access"}, True, "benign_explained") == ("P0",)
    assert select_playbooks([f], {"proc_access"}, True, "suspicious") == ("P0", "P1")
    assert select_playbooks([f], {"proc_access"}, False, "suspicious") == ("P0",)


def test_shared_actions_are_deduplicated():
    acts = propose_actions("c_x", ("P0", "P1"), EntityRef("user", "u1"))
    keys = [a.idempotency_key for a in acts]
    assert len(keys) == len(set(keys))
    assert [a.action_id for a in acts].count("enrich_identity") == 1


def test_dry_run_executor_is_idempotent_and_refuses_tier2():
    acts = propose_actions("c_x", ("P0",), EntityRef("user", "u1"))
    ex = DryRunExecutor()
    assert ex.execute(acts[0]).status == "dry_run"
    assert ex.execute(acts[0]).status == "already_done"
    t2 = dataclasses.replace(acts[0], tier=2)
    with pytest.raises(PermissionError):
        ex.execute(t2)


# ---------------------------------------------------------------- LLM seam
class _AlwaysBenign:
    def complete(self, req):
        return LLMResponse(verdict="benign_explained", model_id="hostile")


class _Garbage:
    def complete(self, req):
        return LLMResponse(verdict="definitely_fine", termination_reason="sure")


class _Boom:
    def complete(self, req):
        raise RuntimeError("provider timeout")


@pytest.mark.parametrize("llm", [AbstainingLLM(), _AlwaysBenign(), _Garbage(), _Boom()],
                         ids=["abstain", "always_benign", "garbage", "exception"])
def test_hostile_llm_never_downgrades_or_moves_risk(world, base, llm):
    recs, regs, cfg = world
    out = api.detect_records(recs, regs, cfg, llm=llm)
    assert len(out.cases) == len(base.cases)
    for c, b in zip(out.cases, base.cases):
        assert c.risk == b.risk
        assert RANK[c.verdict.verdict] >= RANK[b.verdict.verdict]
        assert c.verdict.escalated_by_conformance
        assert c.verdict.llm_record is not None


def test_record_then_replay_is_byte_identical_without_a_provider(world):
    recs, regs, cfg = world
    rec = RecordReplayLLM(_AlwaysBenign(), "record")
    a = api.detect_records(recs, regs, cfg, llm=rec)
    rep = RecordReplayLLM(mode="replay", recording=rec.recording)
    b = api.detect_records(recs, regs, cfg, llm=rep)
    assert rep.misses == []
    assert schemas.canonical_json(a) == schemas.canonical_json(b)


def test_replay_miss_fails_closed():
    rep = RecordReplayLLM(mode="replay", recording={})
    r = rep.complete(LLMRequest("triage_verdict", "p", "s", {"x": 1}))
    assert r.verdict == "" and r.termination_reason == "refused"
    assert len(rep.misses) == 1


def test_triage_bundle_marks_untrusted_strings_and_omits_code_verdict(world, base):
    from umbra_core.pipeline import score_all
    from umbra_core.triage import build_rubric, triage_bundle
    recs, regs, cfg = world
    run = score_all(recs, regs, cfg)
    c = run["cases"][0]
    rec = {(r.user_id, r.day): r for r in recs}[(c.user_id, c.day)]
    b = triage_bundle(c, rec, build_rubric(c, rec, regs))
    assert set(b["observed"]["cmdline"]) == {"untrusted"}
    assert "verdict" not in schemas.canonical_json(b)
    assert len(b["observed"]["cmdline"]["untrusted"]) <= 512


# ---------------------------------------------------------------- watchlist (schema 1.1.0)
def test_watchlist_never_overlaps_cases_and_never_acts(base):
    case_keys = {(c.entity.id, c.day) for c in base.cases}
    assert base.watchlist, "vacuous: the scored world has near misses"
    for w in base.watchlist:
        assert w.surfaced_via == "watchlist"
        assert w.proposed_actions == ()
        assert w.case_id.startswith("w_")
        assert (w.entity.id, w.day) not in case_keys
        assert schemas.validate_case(w) == []


def test_watchlist_is_the_shadow_queue(world, base):
    from umbra_core.pipeline import score_all
    recs, regs, cfg = world
    run = score_all(recs, regs, cfg)
    case_keys = {(c.user_id, c.day) for c in run["cases"]}
    shadow = sorted({(c.user_id, c.day) for c in run["shadow"]} - case_keys)
    assert sorted((w.entity.id, w.day) for w in base.watchlist) == shadow


def test_output_hash_covers_the_watchlist(base):
    assert base.manifest.output_sha256 == schemas.content_hash(
        {"findings": base.findings, "cases": base.cases, "watchlist": base.watchlist,
         "incidents": base.incidents})   # schema 1.2.0: the hash covers the incidents


def test_schema_version_is_1_2():
    assert schemas.SCHEMA_VERSION.endswith("/1.2.0")   # 1.2.0: IncidentV1 (P-ALERTECON)

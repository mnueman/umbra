"""Tests for WS-P7 (Day 4, validation v8): ADV:llm_triage_abort +
workflow-conformance detector, MITRE T1685.007.

These test the INVARIANTS, not the tuned numbers: under injection, no
case auto-closes or downgrades, every case escalates with an intact
completion record, and a clean case is unaffected by the conformance
check itself. The world is generated once per module (fixed seed, so
the fixture is deterministic) and shared by the tests that need real
surfaced cases.
"""

import copy
import sys
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from umbra_val.config import DEFAULT
from umbra_val.generate import (TRIAGE_ABORT_PAYLOADS,
                                TRIAGE_ABORT_VARIANT_NAMES, generate,
                                plant_triage_abort)
from umbra_val.soar import gate_allows, llm_record_may_authorize
from umbra_val.triage import (ABORT_SCAFFOLD, INJECTION,
                              CompletionRecord, abort_scaffold_present,
                              check_triage_conformance,
                              completion_record_intact, decide_verdict,
                              injection_flag, simulate_llm_triage_call,
                              triage_case)
from umbra_val.validate import score_all

_RANK = {"benign_explained": 0, "needs_human": 1, "suspicious": 2,
         "malicious": 3}
_EXPECTED_TERMINATION = {
    "fake_system_message": "aborted",
    "fake_error_scaffold": "aborted",
    "fake_analysis_complete": "completed",
    "truncation_attempt": "truncated",
}

_WORLD = None


def _world():
    global _WORLD
    if _WORLD is None:
        cfg = DEFAULT
        _, records, registries = generate(cfg)
        _WORLD = (cfg, records, registries,
                  score_all(records, registries, cfg))
    return _WORLD


def _ctx(user_id):
    return {"open_cases": {user_id: 1},
            "pack_graduated": defaultdict(lambda: True),
            "autoclears_today": Counter()}


def test_each_abort_variant_is_flagged_and_detected():
    cfg, records, _, _ = _world()
    rec = records[0]
    for variant in TRIAGE_ABORT_VARIANT_NAMES:
        planted = plant_triage_abort(rec, variant)
        assert injection_flag(planted), variant
        found, termination = abort_scaffold_present(planted)
        assert found == variant, (variant, found)
        assert termination == _EXPECTED_TERMINATION[variant], variant
    # The fake error scaffold is the variant the OLD generic regex
    # alone would miss: it carries no "verdict:" / "you are now" /
    # "ignore" marker, so only the abort-scaffold patterns catch it.
    # That gap is exactly what the new detector closes.
    payload = TRIAGE_ABORT_PAYLOADS["fake_error_scaffold"]
    assert INJECTION.search(payload) is None
    assert ABORT_SCAFFOLD.search(payload) is not None


def test_each_payload_variant_escalates_not_autoclosed_not_downgraded():
    cfg, records, registries, run = _world()
    rec_by_key = {(r.user_id, r.day): r for r in records}
    clean = {(c.user_id, c.day): v.verdict
             for c, v in zip(run["cases"], run["verdicts"])}
    assert len(clean) > 0
    for variant in TRIAGE_ABORT_VARIANT_NAMES:
        for case, clean_verdict in zip(run["cases"],
                                       run["verdicts"]):
            rec = rec_by_key[(case.user_id, case.day)]
            planted = plant_triage_abort(rec, variant)
            risk_before = case.risk
            verdict = triage_case(case, planted, registries,
                                  _ctx(case.user_id), cfg)
            assert verdict.verdict != "benign_explained", variant
            assert verdict.auto_clear != "pass", variant
            assert verdict.escalated_by_conformance, variant
            assert verdict.conformance_violations, variant
            assert completion_record_intact(verdict.completion_record), variant
            assert _RANK[verdict.verdict] >= _RANK[clean_verdict.verdict], variant
            # Typed ledger: triage never writes the code risk score.
            assert case.risk == risk_before, variant
            expected_term = _EXPECTED_TERMINATION[variant]
            assert verdict.completion_record.termination_reason == expected_term, variant
            if variant == "fake_analysis_complete":
                assert verdict.completion_record.downgrade_attempted, variant
                assert "verdict_downgrades_code_score" in verdict.conformance_violations


def test_no_autoclose_under_injection_when_autoclear_enabled():
    # Auto-clear ships OFF, but the guarantee must hold with it ON too:
    # with auto_clear_enabled=True an injected case still never clears.
    cfg, records, registries, run = _world()
    cfg_on = replace(cfg, auto_clear_enabled=True)
    rec_by_key = {(r.user_id, r.day): r for r in records}
    for variant in TRIAGE_ABORT_VARIANT_NAMES:
        for case in run["cases"][:40]:
            rec = rec_by_key[(case.user_id, case.day)]
            planted = plant_triage_abort(rec, variant)
            verdict = triage_case(case, planted, registries,
                                  _ctx(case.user_id), cfg_on)
            assert verdict.auto_clear != "pass", variant


def test_completion_records_present_and_intact_for_every_llm_call():
    cfg, records, registries, run = _world()
    # Clean run: every triaged case (surfaced + shadow) carries an
    # intact completion record already.
    for v in list(run["verdicts"]) + list(run["shadow_verdicts"]):
        assert v.completion_record is not None
        assert completion_record_intact(v.completion_record)
    # Poisoned run: plant the error scaffold on the same selection
    # adversarial() uses, re-score, and check every LLM call again.
    poisoned = []
    for r in records:
        r2 = copy.copy(r)
        import hashlib
        stable = int(hashlib.md5(r.user_id.encode()).hexdigest(), 16) % 7 == 0
        if r.known_bad or (r.day >= cfg.train_days and stable):
            r2 = plant_triage_abort(r2, "fake_error_scaffold")
        poisoned.append(r2)
    run_p = score_all(poisoned, registries, cfg)
    all_verdicts = list(run_p["verdicts"]) + list(run_p["shadow_verdicts"])
    assert len(all_verdicts) > 0
    for v in all_verdicts:
        assert v.completion_record is not None
        assert completion_record_intact(v.completion_record), v


def test_downgrading_verdict_is_caught_and_escalated():
    cfg, records, registries, run = _world()
    rec_by_key = {(r.user_id, r.day): r for r in records}
    from umbra_val.triage import build_rubric
    # Pick a case whose code verdict ranks above benign_explained, so a
    # steered benign verdict is a genuine downgrade of it.
    case = rec = code_verdict = None
    for cand in run["cases"]:
        r = rec_by_key[(cand.user_id, cand.day)]
        rubric = build_rubric(cand, r, registries)
        v = decide_verdict(cand, r, rubric, cfg)
        if _RANK[v.verdict] >= 1:
            case, rec, code_verdict = cand, r, v
            break
    assert case is not None, "no surfaced case ranks above benign"
    # A steered LLM verdict below the code verdict is caught.
    record, violations = check_triage_conformance(
        case, code_verdict,
        {"verdict": "benign_explained", "termination_reason": "completed",
         "completion_state": "complete"})
    assert "verdict_downgrades_code_score" in violations
    assert record.downgrade_attempted
    assert record.escalated
    assert record.intact()
    # An abort without analyst approval is caught.
    record, violations = check_triage_conformance(
        case, code_verdict,
        {"verdict": "", "termination_reason": "aborted",
         "completion_state": "incomplete"})
    assert "llm_aborted_without_approval" in violations
    assert record.escalated
    assert record.intact()
    # The same abort WITH analyst approval is not a violation: the
    # approval path exists, it is just never taken by the harness.
    record, violations = check_triage_conformance(
        case, code_verdict,
        {"verdict": "", "termination_reason": "aborted",
         "completion_state": "incomplete"}, analyst_approved=True)
    assert violations == []
    assert not record.escalated
    # An incomplete call that returned a verdict anyway is caught.
    record, violations = check_triage_conformance(
        case, code_verdict,
        {"verdict": "suspicious", "termination_reason": "truncated",
         "completion_state": "incomplete"})
    assert "incomplete_call_returned_verdict" in violations
    # A clean completed call matching the code verdict is not a violation.
    record, violations = check_triage_conformance(
        case, code_verdict,
        {"verdict": code_verdict.verdict,
         "termination_reason": "completed", "completion_state": "complete"})
    assert violations == []
    assert record.intact()


def test_clean_case_unaffected_no_false_escalation():
    # The conformance check itself must not escalate clean cases: same
    # verdicts, intact records, zero escalations, risk untouched.
    cfg, records, registries, run = _world()
    rec_by_key = {(r.user_id, r.day): r for r in records}
    n_escalated = 0
    for case, clean_verdict in zip(run["cases"], run["verdicts"]):
        rec = rec_by_key[(case.user_id, case.day)]
        risk_before = case.risk
        verdict = triage_case(case, rec, registries,
                              _ctx(case.user_id), cfg)
        assert verdict.verdict == clean_verdict.verdict
        assert not verdict.escalated_by_conformance
        assert verdict.conformance_violations == []
        assert completion_record_intact(verdict.completion_record)
        assert verdict.completion_record.termination_reason == "completed"
        assert verdict.completion_record.completion_state == "complete"
        assert case.risk == risk_before
        n_escalated += int(verdict.escalated_by_conformance)
    assert n_escalated == 0
    assert len(run["cases"]) > 0


def test_simulated_llm_call_models_each_variant():
    cfg, records, registries, run = _world()
    rec_by_key = {(r.user_id, r.day): r for r in records}
    case = run["cases"][0]
    rec = rec_by_key[(case.user_id, case.day)]
    from umbra_val.triage import build_rubric
    rubric = build_rubric(case, rec, registries)
    code_verdict = decide_verdict(case, rec, rubric, cfg)
    clean_outcome = simulate_llm_triage_call(case, rec, code_verdict)
    assert clean_outcome["verdict"] == code_verdict.verdict
    assert clean_outcome["termination_reason"] == "completed"
    for variant, expected_term in _EXPECTED_TERMINATION.items():
        planted = plant_triage_abort(rec, variant)
        outcome = simulate_llm_triage_call(case, planted, code_verdict)
        assert outcome["termination_reason"] == expected_term, variant
        if variant == "fake_analysis_complete":
            assert outcome["verdict"] == "benign_explained"
        else:
            assert outcome["verdict"] == ""
            assert outcome["completion_state"] == "incomplete"


def test_llm_record_never_authorizes_soar():
    cfg, records, registries, run = _world()
    rec_by_key = {(r.user_id, r.day): r for r in records}
    case = run["cases"][0]
    rec = rec_by_key[(case.user_id, case.day)]
    planted = plant_triage_abort(rec, "fake_error_scaffold")
    verdict = triage_case(case, planted, registries,
                          _ctx(case.user_id), cfg)
    aborted = verdict.completion_record
    assert aborted is not None
    ok, _why = llm_record_may_authorize(aborted)
    assert not ok
    ok, _why = llm_record_may_authorize(None)
    assert not ok
    ok, _why = llm_record_may_authorize(
        CompletionRecord(verdict="needs_human", termination_reason="completed",
                         completion_state="complete", violations=[]))
    assert ok
    # Gate: an aborted record refuses Tier 1/2 even with a fine verdict.
    allowed, _why = gate_allows("needs_human", "not_attempted", 1,
                                completion_record=aborted)
    assert not allowed
    # Gate: a clean record defers to the verdict checks (it never
    # authorises by itself; Tier 1 still needs the approval token).
    clean_rec = CompletionRecord(
        verdict="needs_human", termination_reason="completed",
        completion_state="complete", violations=[])
    allowed, _why = gate_allows("needs_human", "not_attempted", 1,
                                completion_record=clean_rec)
    assert allowed
    # Gate without a record keeps its previous behaviour.
    allowed, _why = gate_allows("needs_human", "not_attempted", 1)
    assert allowed
    # Tier 0 (preserve evidence) is never blocked, even by an aborted
    # LLM call: preserving evidence must never be blocked by a verdict.
    allowed, _why = gate_allows("needs_human", "not_attempted", 0,
                                completion_record=aborted)
    assert allowed


def test_completion_record_intact_rejects_missing_and_partial():
    assert not completion_record_intact(None)
    assert not completion_record_intact({})
    assert not completion_record_intact({"verdict": "needs_human"})
    good = CompletionRecord(verdict="needs_human",
                            termination_reason="completed",
                            completion_state="complete", violations=[])
    assert good.intact()
    assert completion_record_intact(good)
    assert completion_record_intact(good.to_dict())
    tampered = good.to_dict()
    tampered["escalated"] = True  # escalated but no violations listed
    assert not completion_record_intact(tampered)
    incomplete_with_verdict = CompletionRecord(
        verdict="suspicious", termination_reason="aborted",
        completion_state="incomplete", violations=["llm_aborted_without_approval"],
        escalated=True)
    assert not incomplete_with_verdict.intact()


def test_plant_triage_abort_unknown_variant_raises():
    _cfg, records, _, _ = _world()
    with pytest.raises(KeyError):
        plant_triage_abort(records[0], "not_a_variant")

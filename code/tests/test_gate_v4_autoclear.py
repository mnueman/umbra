"""v5 gate v4 + auto-clear tests (gate spec sections 2.7, 4.7, 6).

Fast unit tests run on synthetic inputs. The gate controls (section 2.7
items 3-4) run against a real _retrain_runs fixture (session-scoped: one
champion + challenger pair per test session, about 15 seconds).

Two spec corrections are recorded here as tests, found by measurement:
- The positive control "same run passed as both" CANNOT ship True: checks
  5 and 6 fail structurally (leaked 180, ramp leak 50) because the
  retrain quarantine overlaps the champion's trained keys in days 10-29.
  The test asserts checks 1/1b/2a/2b/2c pass with lost 0 AND that
  checks 5/6 fail for that documented reason.
- The same-training-window challenger loses 2 ramp-tail days that were
  never near-misses for the challenger (not ledger-captured), so it
  reaches 10/11, not 11/11. The test asserts that structure.
"""
from __future__ import annotations

import copy
from collections import Counter, defaultdict
from types import SimpleNamespace

import pytest

from dataclasses import replace as _replace_cfg

from umbra_val.config import DEFAULT as _SHIPPED

# v6 (Claude Day 3 reply): auto-clear ships OFF, which also stops routing
# to the triage fast path. This file tests the ON-path machinery (Muse's
# v5 design, kept intact as the re-enable path), so it runs against the
# shipped config with ONLY auto_clear_enabled flipped on. Every assertion
# below is unchanged from v5.
DEFAULT = _replace_cfg(_SHIPPED, auto_clear_enabled=True)
from umbra_val.detectors import Finding
from umbra_val.generate import generate
from umbra_val.risk import build_cases, find_adjacency_partner
from umbra_val.scorecard import score_auto_clear_evidence
from umbra_val.triage import reevaluate_triage_queue
from umbra_val.validate import (_check1_slices, _mcnemar_p,
                                autoclear_synthetic_checks, retrain_gate_v4,
                                score_all)


# ---------------------------------------------------------------- McNemar

@pytest.mark.parametrize("b,c,expected_p,passes", [
    (16, 8, 0.0758, True), (16, 7, 0.0466, False),
    (11, 4, 0.0592, True), (11, 3, 0.0287, False),
    (0, 0, 1.0, True),
])
def test_mcnemar_thresholds(b, c, expected_p, passes):
    # Expected p-values are hard-coded from math.comb, computed
    # independently of the gate code (verified against the spec table).
    assert round(_mcnemar_p(b, c), 4) == expected_p
    assert (_mcnemar_p(b, c) >= 0.05) == passes


# ------------------------------------------------------------ check 1 slices

def _bad(days):
    """days: {user: [(day, attack_type)]} -> bad dict of fake records."""
    return {(u, d): SimpleNamespace(attack_type=t)
            for u, ds in days.items() for d, t in ds}


def _slices(lost, bad, ledger_rows):
    non_ramp, ramp_first, ramp_tail, captured, _ = _check1_slices(
        sorted(lost), bad, ledger_rows)
    return non_ramp, ramp_first, ramp_tail, captured


def _check1_pass(non_ramp, ramp_first, ramp_tail, captured):
    return (len(non_ramp) + len(ramp_first) == 0
            and len(ramp_tail) <= 2 and all(captured.values()))


def test_slice_non_ramp_one_fails():
    bad = _bad({"u1": [(50, "spray"), (51, "spray")]})
    non_ramp, ramp_first, ramp_tail, captured = _slices(
        [("u1", 51)], bad, [])
    assert non_ramp == [("u1", 51)] and not ramp_first and not ramp_tail
    assert not _check1_pass(non_ramp, ramp_first, ramp_tail, captured)


def test_slice_ramp_tail_two_captured_passes():
    bad = _bad({"u2": [(d, "ramp") for d in range(48, 56)]})
    rows = [{"user_id": "u2", "day": d, "promoted": False} for d in (50, 51)]
    non_ramp, ramp_first, ramp_tail, captured = _slices(
        [("u2", 50), ("u2", 51)], bad, rows)
    assert ramp_tail == [("u2", 50), ("u2", 51)]
    assert captured == {("u2", 50): True, ("u2", 51): True}
    assert _check1_pass(non_ramp, ramp_first, ramp_tail, captured)


def test_slice_ramp_tail_three_fails():
    bad = _bad({"u2": [(d, "ramp") for d in range(48, 56)]})
    rows = [{"user_id": "u2", "day": d, "promoted": False} for d in (50, 51, 52)]
    non_ramp, ramp_first, ramp_tail, captured = _slices(
        [("u2", 50), ("u2", 51), ("u2", 52)], bad, rows)
    assert len(ramp_tail) == 3
    assert not _check1_pass(non_ramp, ramp_first, ramp_tail, captured)


def test_slice_ramp_tail_not_captured_fails():
    bad = _bad({"u2": [(d, "ramp") for d in range(48, 56)]})
    non_ramp, ramp_first, ramp_tail, captured = _slices(
        [("u2", 50)], bad, [])
    assert ramp_tail == [("u2", 50)] and captured == {("u2", 50): False}
    assert not _check1_pass(non_ramp, ramp_first, ramp_tail, captured)


def test_slice_ramp_first_day_lost_fails():
    bad = _bad({"u2": [(d, "ramp") for d in range(48, 56)]})
    rows = [{"user_id": "u2", "day": 48, "promoted": False}]
    non_ramp, ramp_first, ramp_tail, captured = _slices(
        [("u2", 48)], bad, rows)
    assert ramp_first == [("u2", 48)] and not ramp_tail
    assert not _check1_pass(non_ramp, ramp_first, ramp_tail, captured)


def test_slice_promoted_row_for_lost_day_raises():
    bad = _bad({"u2": [(d, "ramp") for d in range(48, 56)]})
    rows = [{"user_id": "u2", "day": 50, "promoted": True}]
    with pytest.raises(ValueError, match="harness bug"):
        _slices([("u2", 50)], bad, rows)


# ------------------------------------------------------- adjacency (synthetic)

def _mk_finding(detector_id, family, tactic, technique, weight, pct, day,
                user, channel):
    return Finding(detector_id=detector_id, family=family, tactic=tactic,
                   technique=technique, pct=pct, weight=weight, day=day,
                   user_id=user, evidence_ids=["ev_0"], raw=0.0,
                   channel=channel)


@pytest.fixture(scope="module")
def world():
    _entities, records, registries = generate(DEFAULT)
    return records, registries


def _benign_rec(records, user, day, reason=None):
    rec = copy.copy(next(r for r in records
                         if r.user_id == user and r.day == day))
    rec.privileged = False
    rec.critical = False
    rec.intel_hit = False
    rec.injection = False
    rec.cmdline = ""
    rec.user_agent = ""
    rec.known_bad = False
    rec.attack_type = ""
    if reason == "scheduled_job":
        rec.benign_change = "scheduled_job"
        rec.change_ticket = True
        rec.archive_process = True
    else:
        rec.benign_change = ""
    return rec


def test_find_adjacency_partner_nearest_and_leg2():
    by_user = {"u1": [
        _mk_finding("rare_process", "FSR", "Credential Access", "T1003",
                    1.0, 0.99, 39, "u1", "exec"),
        _mk_finding("seq_anomaly", "SEQ", "Credential Access", "T1003",
                    0.9, 0.99, 40, "u1", "seq"),
        _mk_finding("rare_dest_host", "FSR", "Lateral Movement", "T1021",
                    1.0, 1.0, 41, "u1", "host"),
    ]}
    d1, pair = find_adjacency_partner(by_user, "u1", 41, 2, DEFAULT)
    assert (d1, pair) == (40, "Credential Access->Lateral Movement")


def test_find_adjacency_partner_same_day_ignored_and_window_zero():
    by_user = {"u1": [
        _mk_finding("rare_process", "FSR", "Credential Access", "T1003",
                    1.0, 0.99, 41, "u1", "exec"),
        _mk_finding("rare_dest_host", "FSR", "Lateral Movement", "T1021",
                    1.0, 1.0, 41, "u1", "host"),
    ]}
    # Same-day leg 1 never counts as its own partner.
    assert find_adjacency_partner(by_user, "u1", 41, 2, DEFAULT) == (None, None)
    # Window 0 disables the branch entirely.
    assert find_adjacency_partner(by_user, "u1", 41, 0, DEFAULT) == (None, None)


def test_find_adjacency_partner_excludes_vol_failed_logons():
    # vol_failed_logons is Initial Access (T1110), not Credential Access,
    # so it is never a leg 1 finding even at pct 1.0.
    by_user = {"u1": [
        _mk_finding("vol_failed_logons", "VOL", "Initial Access", "T1110",
                    1.0, 1.0, 40, "u1", "auth"),
        _mk_finding("rare_dest_host", "FSR", "Lateral Movement", "T1021",
                    1.0, 1.0, 41, "u1", "host"),
    ]}
    assert find_adjacency_partner(by_user, "u1", 41, 2, DEFAULT) == (None, None)


def test_adjacency_surfaces_in_build_cases_and_window_zero_does_not(world):
    records, _registries = world
    user = "u001"
    rec39 = _benign_rec(records, user, 39)
    rec41 = _benign_rec(records, user, 41)
    findings = {
        (user, 39): [_mk_finding("rare_process", "FSR", "Credential Access",
                                 "T1003", 1.0, 0.99, 39, user, "exec")],
        (user, 41): [
            _mk_finding("vol_egress", "VOL", "Exfiltration", "T1041",
                        1.0, 1.0, 41, user, "egress_vol"),
            _mk_finding("peer_egress", "PEER", "Exfiltration", "T1041",
                        0.8, 1.0, 41, user, "egress_vol"),
            _mk_finding("rare_dest_host", "FSR", "Lateral Movement", "T1021",
                        1.0, 1.0, 41, user, "host"),
            _mk_finding("trend_egress", "TREND", "Exfiltration", "T1030",
                        1.0, 1.0, 41, user, "egress_vol"),
        ],
    }
    recs = {(user, 39): rec39, (user, 41): rec41}
    from dataclasses import replace as _replace
    cfg_on = _replace(DEFAULT, adjacency_window=2)
    ledger: list = []
    cases = build_cases(findings, recs, cfg_on, ledger_out=ledger)
    assert len(cases) == 1
    assert cases[0].adjacency is True
    assert cases[0].adjacency_link == f"{user}:39"
    assert cases[0].adjacency_pair == "Credential Access->Lateral Movement"
    assert cases[0].channels == {"egress_vol", "host", "adjacency"}
    assert cases[0].near_miss is False
    assert len(ledger) == 1 and ledger[0]["promoted"] is True
    assert ledger[0]["promotion_reason"] == "adjacency"
    # The ledger row carries REAL channels only, never the synthetic one.
    assert ledger[0]["channels"] == ["egress_vol", "host"]
    # Window 0: the same day is a near-miss in shadow, never a case.
    cfg_off = _replace(DEFAULT, adjacency_window=0)
    shadow: list = []
    cases_off = build_cases(findings, recs, cfg_off, shadow_out=shadow)
    assert cases_off == []
    assert len(shadow) == 1 and shadow[0].adjacency is False


# ------------------------------------------------------- triage routing

def _sched_findings(user, day):
    return [
        _mk_finding("vol_egress", "VOL", "Exfiltration", "T1041",
                    1.0, 1.0, day, user, "egress_vol"),
        _mk_finding("peer_egress", "PEER", "Exfiltration", "T1041",
                    0.8, 1.0, day, user, "egress_vol"),
        _mk_finding("peer_archive", "PEER", "Collection", "T1560",
                    0.9, 1.0, day, user, "files"),
        _mk_finding("vol_file_reads", "VOL", "Collection", "T1005",
                    0.9, 1.0, day, user, "files"),
    ]


def test_triage_routing_verified_benign_goes_to_queue(world):
    records, _registries = world
    user, day = "u001", 41
    rec = _benign_rec(records, user, day, reason="scheduled_job")
    findings = {(user, day): _sched_findings(user, day)}
    triage: list = []
    shadow: list = []
    cases = build_cases(findings, {(user, day): rec}, DEFAULT,
                        shadow_out=shadow, triage_out=triage)
    assert cases == [] and shadow == []
    assert len(triage) == 1 and triage[0].triage_queue is True
    assert triage[0].channels == {"egress_vol", "files"}


def test_triage_routing_unverified_goes_to_shadow(world):
    records, _registries = world
    user, day = "u001", 41
    rec = _benign_rec(records, user, day)
    findings = {(user, day): _sched_findings(user, day)}
    triage: list = []
    shadow: list = []
    cases = build_cases(findings, {(user, day): rec}, DEFAULT,
                        shadow_out=shadow, triage_out=triage)
    assert cases == [] and triage == []
    assert len(shadow) == 1


def test_triage_routing_trend_in_window_blocks_entry(world):
    records, _registries = world
    user, day = "u001", 41
    rec = _benign_rec(records, user, day, reason="scheduled_job")
    # A TREND finding on the previous day, below the pct floor so it
    # adds no channel or risk, still blocks triage entry by design.
    findings = {
        (user, day - 1): [_mk_finding("trend_failed_logons", "TREND",
                                      "Credential Access", "T1110",
                                      1.0, 0.90, day - 1, user, "auth")],
        (user, day): _sched_findings(user, day),
    }
    rec_prev = _benign_rec(records, user, day - 1)
    triage: list = []
    shadow: list = []
    cases = build_cases(findings, {(user, day): rec, (user, day - 1): rec_prev},
                        DEFAULT, shadow_out=shadow, triage_out=triage)
    assert cases == [] and triage == []
    assert len(shadow) == 1


# ------------------------------------------------------- entry residual gate

def test_entry_residual_gate_forged_spray_escalates_and_genuine_clears(world):
    records, _registries = world
    user, day = "u001", 41
    rec = _benign_rec(records, user, day, reason="scheduled_job")
    rec.off_hours_logons = 0
    rec.new_country = False
    rec_next = _benign_rec(records, user, day + 1)
    recs = {(user, day): rec, (user, day + 1): rec_next}
    from umbra_val.risk import EntityCase
    # Forged spray: an unexplained vol_failed_logons at pct 1.0 adds
    # exactly 10.0 residual points, so the entry gate fires at once.
    spray = EntityCase(user_id=user, day=day, risk=40.0,
                       families={"VOL", "PEER"}, tactics={"Initial Access"},
                       findings=_sched_findings(user, day),
                       channels={"egress_vol", "files"},
                       window=_sched_findings(user, day) + [
                           _mk_finding("vol_failed_logons", "VOL",
                                       "Initial Access", "T1110",
                                       1.0, 1.0, day, user, "auth")],
                       triage_queue=True)
    genuine = EntityCase(user_id=user, day=day, risk=36.0,
                         families={"VOL", "PEER"},
                         tactics={"Exfiltration"},
                         findings=_sched_findings(user, day),
                         channels={"egress_vol", "files"},
                         window=_sched_findings(user, day),
                         triage_queue=True)
    findings_by_key = {(user, day): _sched_findings(user, day)}
    out = reevaluate_triage_queue([spray, genuine], findings_by_key, recs,
                                  {}, DEFAULT)
    by_key = {(o["user_id"], o["day"]): o for o in out}
    assert len(out) == 2
    assert by_key[(user, day)]["outcome"] in ("escalated", "cleared")
    spray_out = [o for o in out if o["entry_residual"] >= 10.0][0]
    assert spray_out["outcome"] == "escalated"
    assert spray_out["escalate_reason"] == "entry_residual_ge_10"
    genuine_out = [o for o in out if o["entry_residual"] < 10.0][0]
    assert genuine_out["outcome"] == "cleared"
    assert genuine_out["cleared_day"] == day + 1


# ------------------------------------------------------- gap verdict guard

def test_gap_only_case_with_unexplained_gap_never_benign_explained(world):
    """v5: a verified reason cannot explain an unexplained telemetry gap.
    A silent attack day (no detector findings, residual 0) with a forged
    scheduled_job reason must go to human review, never auto-clear."""
    from umbra_val.risk import EntityCase
    from umbra_val.triage import build_rubric, decide_verdict, triage_case
    records, _registries = world
    user, day = "u001", 41
    rec = _benign_rec(records, user, day, reason="scheduled_job")
    rec.off_hours_logons = 0
    rec.new_country = False
    gap_only = EntityCase(user_id=user, day=day, risk=36.0,
                          families=set(), tactics=set(), findings=[],
                          channels={"logging"}, window=[],
                          gap_score=90.0, gap_exception=True,
                          gap_explanation="unexplained", triage_queue=False)
    rubric = build_rubric(gap_only, rec, {})
    verdict = decide_verdict(gap_only, rec, rubric, DEFAULT)
    assert verdict.verdict == "needs_human"
    # triage_case must not crash on the empty findings/window.
    from collections import Counter, defaultdict
    ctx = {"open_cases": {}, "pack_graduated": defaultdict(lambda: True),
           "autoclears_today": Counter()}
    v2 = triage_case(gap_only, rec, {}, ctx, DEFAULT)
    assert v2.verdict == "needs_human" and v2.auto_clear != "pass"


def test_gap_only_case_with_explained_gap_can_close(world):
    """Same shape, but the channel itself attributes the gap to
    maintenance: the reason can then close it (residual 0, verified)."""
    from umbra_val.risk import EntityCase
    from umbra_val.triage import build_rubric, decide_verdict
    records, _registries = world
    user, day = "u001", 41
    rec = _benign_rec(records, user, day, reason="scheduled_job")
    rec.off_hours_logons = 0
    rec.new_country = False
    gap_only = EntityCase(user_id=user, day=day, risk=36.0,
                          families=set(), tactics=set(), findings=[],
                          channels={"logging"}, window=[],
                          gap_score=90.0, gap_exception=True,
                          gap_explanation="maintenance", triage_queue=False)
    rubric = build_rubric(gap_only, rec, {})
    verdict = decide_verdict(gap_only, rec, rubric, DEFAULT)
    assert verdict.verdict == "benign_explained"


@pytest.mark.parametrize("explanation", [
    "unexplained", "service_stopped", "log_full", "recon",
])
def test_gap_explanations_that_block_benign_close(world, explanation):
    """service_stopped / log_full describe WHAT happened, not WHY, so
    they block a benign close exactly like "unexplained" does."""
    from umbra_val.risk import EntityCase
    from umbra_val.triage import build_rubric, decide_verdict
    records, _registries = world
    user, day = "u001", 41
    rec = _benign_rec(records, user, day, reason="scheduled_job")
    rec.off_hours_logons = 0
    rec.new_country = False
    gap_only = EntityCase(user_id=user, day=day, risk=36.0,
                          families=set(), tactics=set(), findings=[],
                          channels={"logging"}, window=[],
                          gap_score=90.0, gap_exception=True,
                          gap_explanation=explanation, triage_queue=False)
    rubric = build_rubric(gap_only, rec, {})
    verdict = decide_verdict(gap_only, rec, rubric, DEFAULT)
    assert verdict.verdict == "needs_human"


# ------------------------------------------------------- no-input guard

def test_no_input_guard_scores_zero_not_proven():
    score, math = score_auto_clear_evidence({"entries": 0, "parts": {}})
    assert score == 0.0 and "NOT PROVEN" in math


def test_auto_clear_evidence_proven_shape():
    score, _math = score_auto_clear_evidence({
        "entries": 50, "cleared": 45, "clear_rate": 0.9,
        "qa_agreement": 1.0,
        "parts": {"1_input": True, "2_clear_rate": True,
                  "3_known_bad_never_clear": True,
                  "4_checks_exercised": True, "5_qa": True}})
    assert score == 100.0


# ------------------------------------------------------- synthetic six checks

def test_autoclear_synthetic_checks_all_proven(world):
    records, _registries = world
    user, day = "u001", 41
    rec = _benign_rec(records, user, day, reason="scheduled_job")
    rec.off_hours_logons = 0
    rec.new_country = False
    from umbra_val.risk import EntityCase
    entry = EntityCase(user_id=user, day=day, risk=36.0,
                       families={"VOL", "PEER"},
                       tactics={"Exfiltration"},
                       findings=_sched_findings(user, day),
                       channels={"egress_vol", "files"},
                       window=_sched_findings(user, day),
                       triage_queue=True)
    out = autoclear_synthetic_checks(
        DEFAULT, [entry], {(user, day): rec})
    for name in ("low_stakes", "verified_reason", "agreement",
                 "nothing_else", "pack_graduated", "daily_cap"):
        assert out[name]["proven"] is True, (name, out[name])


# ------------------------------------------------------- gate controls (slow)

@pytest.fixture(scope="module")
def retrain_runs(world):
    from umbra_val.validate import _retrain_runs
    records, registries = world
    return _retrain_runs(records, registries, DEFAULT, True)


# v10 (Claude): with ramp_closure ON (the shipped default) the real
# gate keeps only 1 ramp-tail lost day, so controls (b) and (c), which
# need 2 and 3 real ramp-tail days to exercise the slice budget, run on
# the closure-OFF configuration. The controls test the gate's slice
# logic, which closure does not touch; the closure itself is tested by
# the R5 measurements and the control-(a) pin.
CFG_NC = _replace_cfg(DEFAULT, ramp_closure=False)


@pytest.fixture(scope="module")
def retrain_runs_nc(world):
    from umbra_val.validate import _retrain_runs
    records, registries = world
    return _retrain_runs(records, registries, CFG_NC, True)


@pytest.fixture(scope="module")
def gate_v4_real_nc(world, retrain_runs_nc):
    records, registries = world
    return retrain_gate_v4(records, registries, CFG_NC, runs=retrain_runs_nc)


@pytest.fixture(scope="module")
def gate_v4_real(world, retrain_runs):
    records, registries = world
    return retrain_gate_v4(records, registries, DEFAULT, runs=retrain_runs)


def _parse_day(s):
    """'u004:53 (spray)' -> ('u004', 53)."""
    u, day = s.split(" ")[0].split(":")
    return u, int(day)


def _lost_known_bad(gate):
    """Full known-bad lost set from a gate v4 check-1 detail."""
    d1 = gate["checks"]["1_lost_known_bad_sliced"]["detail"]
    out = set()
    for lst in (d1["non_ramp_lost"], d1["ramp_first_lost"], d1["ramp_tail_lost"]):
        for s in lst:
            out.add(_parse_day(s))
    return out


def _filtered_runs(retrain_runs, keep_lost, lost_known_bad):
    """Champion with only `keep_lost` known-bad lost days kept (all other
    known-bad lost days removed from the champion's case list),
    challenger unchanged. `keep_lost` and `lost_known_bad` are sets of
    (user, day). Benign lost days are never filtered: the gate's lost
    set is known-bad days only, and the control must move nothing else."""
    champ = retrain_runs["champion"]
    champ_cases = [c for c in champ["cases"]
                   if (c.user_id, c.day) not in (lost_known_bad - set(keep_lost))]
    champ2 = dict(champ)
    champ2["cases"] = champ_cases
    return {"champion": champ2, "challenger": retrain_runs["challenger"],
            "quarantine": retrain_runs["quarantine"], "v2_start": 10}


def _other_checks_pass(gate, skip=()):
    for name in ("2a_recall_floor", "2b_recall_noninferiority", "2c_mcnemar",
                 "3_precision_at_budget", "4_case_budget_impact",
                 "5_quarantine_coverage", "6_ramp_suspect_in_training",
                 "7_feature_drift_psi", "8_score_distribution"):
        if name in skip:
            continue
        assert gate["checks"][name]["pass"] is True, name


def test_gate_controls_positive_same_run(world, retrain_runs):
    records, registries = world
    runs_same = {"champion": retrain_runs["champion"],
                 "challenger": retrain_runs["champion"],
                 "quarantine": retrain_runs["quarantine"], "v2_start": 10}
    g = retrain_gate_v4(records, registries, DEFAULT, runs=runs_same)
    assert g["checks"]["1_lost_known_bad_sliced"]["pass"] is True
    assert g["checks"]["1b_lost_entities"]["pass"] is True
    assert g["checks"]["2a_recall_floor"]["pass"] is True
    assert g["checks"]["2b_recall_noninferiority"]["pass"] is True
    assert g["checks"]["2c_mcnemar"]["pass"] is True
    assert g["checks"]["2c_mcnemar"]["measured"] == 1.0
    # Checks 5 and 6 fail STRUCTURALLY for this construction: the
    # retrain quarantine overlaps the champion's trained keys in days
    # 10-29 (contamination around champion cases), so the same run
    # passed as both can never satisfy them. That is a spec error in
    # the gate spec's positive-control expectation, recorded here.
    assert g["checks"]["5_quarantine_coverage"]["pass"] is False
    assert g["checks"]["5_quarantine_coverage"]["measured"]["leaked_into_training"] > 0
    assert g["checks"]["6_ramp_suspect_in_training"]["pass"] is False


def test_gate_controls_positive_same_window(world, retrain_runs):
    records, registries = world
    chall_win = score_all(records, registries, DEFAULT,
                          train_days=30, train_start=0,
                          prior=retrain_runs["champion"]["baselines"],
                          quarantine=retrain_runs["quarantine"],
                          warm_start=False)
    runs_win = {"champion": retrain_runs["champion"],
                "challenger": chall_win,
                "quarantine": retrain_runs["quarantine"], "v2_start": 10}
    g = retrain_gate_v4(records, registries, DEFAULT, runs=runs_win)
    d1 = g["checks"]["1_lost_known_bad_sliced"]["detail"]
    # Measured v8 (P3 + P4(a)): the mildest possible retrain (the
    # champion's exact training window, only the quarantine differs)
    # now reaches 7/11, not the v5 9/11. The lost days are 1
    # ramp-first (u144:48) and 12 ramp-tail (u144:49,52,53,54,55,59
    # and u166:50,51,55,56,57,58), 1 entity lost (u166); McNemar
    # fails (p 0.0001) and the p95 score distribution shifts 0.173
    # (check 8). Why it moved: the P4(a) suspect source adds
    # contamination windows around suspect days 30-39 that reach
    # back into days 23-29 of this control's 0-29 train window, and
    # the P3 bank fit now honours the quarantine, thinning the
    # 20-29 calibration reference; the control challenger therefore
    # diverges from the champion more than the v5 one did. Checks 5
    # and 6 now PASS (required 730, missing 0, leaked 0): the
    # suspect source also closes the coverage gap the control used
    # to expose. The control's conclusion stands, more strongly:
    # no construction tried ships True on this world, and the
    # gate's pass-ability is proven by control (b), not here.
    # v10 (Claude, measured with ramp_closure ON and the two new RULE
    # detectors): 8/11. Check 8 now passes (p95 shift 0.123), ramp-tail
    # lost 14 (u144:49,53-59 and u166:50,51,55-58), ramp-first u144:48,
    # non-ramp none, 1 entity lost, McNemar still fails. The control's
    # conclusion is unchanged: this construction does not ship.
    assert g["n_pass"] == 8 and g["n_checks"] == 11
    assert g["checks"]["1_lost_known_bad_sliced"]["pass"] is False
    assert len(d1["ramp_tail_lost"]) == 14
    assert d1["non_ramp_lost"] == []
    assert d1["ramp_first_lost"] == ["u144:48 (ramp)"]
    assert g["checks"]["1b_lost_entities"]["measured"] == 1
    assert g["checks"]["2c_mcnemar"]["pass"] is False
    assert g["checks"]["8_score_distribution"]["pass"] is True
    assert g["checks"]["5_quarantine_coverage"]["pass"] is True
    assert g["checks"]["6_ramp_suspect_in_training"]["pass"] is True
    _other_checks_pass(g, skip=("1_lost_known_bad_sliced",
                                "1b_lost_entities", "2c_mcnemar"))


def _inject_captured_rows(runs, keep):
    """Return a runs dict whose challenger ledger marks every day in
    `keep` as ledger-captured (a row with promoted False), adding a
    minimal synthetic row where the real ledger has none. Test-only
    construction: the gate reads only (user_id, day, promoted) from a
    ledger row, so a minimal row is a faithful simulation of a day the
    challenger saw as a near-miss and held for review."""
    chall = dict(runs["challenger"])
    ledger = list(chall.get("near_miss_ledger", []))
    have = {(r["user_id"], r["day"]) for r in ledger}
    for (u, d) in sorted(keep):
        if (u, d) not in have:
            ledger.append({"user_id": u, "day": d, "risk": 0.0,
                           "channels": [], "families": [], "findings": [],
                           "gap_score": 0.0, "reason_code_or_null": None,
                           "promoted": False, "promotion_reason": None})
    chall["near_miss_ledger"] = ledger
    out = dict(runs)
    out["challenger"] = chall
    return out


def test_gate_controls_negative_a(world, retrain_runs, gate_v4_real):
    records, registries = world
    d1 = gate_v4_real["checks"]["1_lost_known_bad_sliced"]["detail"]
    assert d1["non_ramp_lost"], "need a non-ramp lost day for control (a)"
    kept = _parse_day(d1["non_ramp_lost"][0])
    runs_a = _filtered_runs(retrain_runs, {kept}, _lost_known_bad(gate_v4_real))
    g = retrain_gate_v4(records, registries, DEFAULT, runs=runs_a)
    assert g["checks"]["1_lost_known_bad_sliced"]["pass"] is False
    assert g["checks"]["1_lost_known_bad_sliced"]["detail"]["non_ramp_lost"] == \
        [d1["non_ramp_lost"][0]]
    _other_checks_pass(g, skip=("1_lost_known_bad_sliced",
                                "1b_lost_entities"))


def test_gate_controls_negative_b(world, retrain_runs_nc, gate_v4_real_nc):
    records, registries = world
    d1 = gate_v4_real_nc["checks"]["1_lost_known_bad_sliced"]["detail"]
    assert len(d1["ramp_tail_lost"]) >= 2, \
        "need 2 ramp-tail lost days for control (b)"
    keep = {_parse_day(s) for s in d1["ramp_tail_lost"][:2]}
    runs_b = _filtered_runs(retrain_runs_nc, keep, _lost_known_bad(gate_v4_real_nc))
    runs_b = _inject_captured_rows(runs_b, keep)
    g = retrain_gate_v4(records, registries, CFG_NC, runs=runs_b)
    # Check 1 passes: exactly 2 ramp-tail lost days, both ledger-captured,
    # within the budget of 2. This proves the slice rule is reachable, not
    # vacuous. Ship stays False because check 1b still fails on u018/u075:
    # those entities are lost via BENIGN champion days (u018 day 46, u075
    # days 40/42/43) the challenger never surfaces at all, which no
    # known-bad-day filter can fix. 1b is a separate, entity-level
    # problem from the slice rule; the control's purpose is check 1 only.
    assert g["checks"]["1_lost_known_bad_sliced"]["pass"] is True
    assert g["ship"] is False
    # 1b keeps failing on the entities lost via benign champion days;
    # filtering known-bad lost days can only shrink the lost-entity set
    # (u123 drops out with its only day), never grow it.
    real_1b = set(gate_v4_real_nc["checks"]["1b_lost_entities"]["detail"])
    assert set(g["checks"]["1b_lost_entities"]["detail"]) == real_1b - {"u123"}
    _other_checks_pass(g, skip=("1_lost_known_bad_sliced",
                                "1b_lost_entities"))


def test_gate_controls_negative_c(world, retrain_runs_nc, gate_v4_real_nc):
    records, registries = world
    d1 = gate_v4_real_nc["checks"]["1_lost_known_bad_sliced"]["detail"]
    assert len(d1["ramp_tail_lost"]) >= 3, \
        "need 3 ramp-tail lost days for control (c)"
    keep = {_parse_day(s) for s in d1["ramp_tail_lost"][:3]}
    runs_c = _filtered_runs(retrain_runs_nc, keep, _lost_known_bad(gate_v4_real_nc))
    runs_c = _inject_captured_rows(runs_c, keep)
    g = retrain_gate_v4(records, registries, CFG_NC, runs=runs_c)
    assert g["checks"]["1_lost_known_bad_sliced"]["pass"] is False
    assert len(g["checks"]["1_lost_known_bad_sliced"]["detail"]["ramp_tail_lost"]) == 3
    _other_checks_pass(g, skip=("1_lost_known_bad_sliced",
                                "1b_lost_entities"))


def test_gate_controls_negative_d(world, retrain_runs, gate_v4_real):
    records, registries = world
    d1 = gate_v4_real["checks"]["1_lost_known_bad_sliced"]["detail"]
    assert d1["ramp_tail_lost"], "need a ramp-tail lost day for control (d)"
    kept = _parse_day(d1["ramp_tail_lost"][0])
    keep = {kept}
    runs_d = _filtered_runs(retrain_runs, keep, _lost_known_bad(gate_v4_real))
    # Remove the kept day's ledger row: it is now NOT ledger-captured.
    chall = dict(runs_d["challenger"])
    chall["near_miss_ledger"] = [
        r for r in runs_d["challenger"].get("near_miss_ledger", [])
        if (r["user_id"], r["day"]) != kept]
    runs_d["challenger"] = chall
    g = retrain_gate_v4(records, registries, DEFAULT, runs=runs_d)
    assert g["checks"]["1_lost_known_bad_sliced"]["pass"] is False
    kept_key = f"{kept[0]}:{kept[1]}"
    assert g["checks"]["1_lost_known_bad_sliced"]["detail"]["ramp_tail_ledger"][kept_key]["captured"] is False
    _other_checks_pass(g, skip=("1_lost_known_bad_sliced",
                                "1b_lost_entities"))

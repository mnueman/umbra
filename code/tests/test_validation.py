"""Tests for Umbra validation v2 (v1 tests kept, v2 tests appended).

These test the INVARIANTS, not the tuned numbers: determinism, the
injection rule, the auto-clear gates, calibration ranges. A test that
asserts a specific recall would be testing the synthetic data, not the
system - the harness measures recall, the tests guard the guarantees.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from umbra_val.config import DEFAULT
from umbra_val.determinism import (byte_diff, determinism_suite,
                                   llm_replay_test, replay_test, seed_pinning)
from umbra_val.generate import generate
from umbra_val.scorecard import build_scorecard
from umbra_val.validate import (adversarial, backtest, score_all,
                                stability_check)


def _run():
    cfg = DEFAULT
    _, records, registries = generate(cfg)
    return cfg, records, registries, score_all(records, registries, cfg)


def test_determinism_replay_identical():
    cfg, records, registries, _ = _run()
    stab = stability_check(records, registries, cfg)
    assert stab["identical"], "re-run diverged - replay is broken"
    assert stab["run_a_hash"] == stab["run_b_hash"]


def test_scores_are_calibrated_percentiles():
    _, _, _, run = _run()
    for case in run["cases"]:
        for f in case.findings:
            assert 0.95 <= f.pct <= 1.0, f"finding below MIN_PCT: {f.pct}"


def test_surface_gate_requires_corroboration_for_everyone():
    """v2: Moses hard rule - 2+ independent families AND >= min_channels
    distinct evidence channels for EVERY surfaced case, privileged too.
    v3: the ONLY waiver is the narrow LOGGING-gap exception (research
    §A.6b): gap_score >= 70 plus a T1685 rule / privileged action /
    unexplained gap on a critical asset. The risk bar still applies.
    v8 P1 (rewritten to the measured new state, Day 4 WS-P1, reason
    recorded): the RULE anchor is a SECOND waiver, pre-registered in
    prereg-v8.md P1 and shipped on the range world (recall 0.855 -> 0.867,
    precision 0.590 -> 0.593, cases/day 8.93 -> 9.00, 0 false-benign). An
    anchor case surfaces with EXACTLY 2 channels, >= 2 families, risk >=
    the bar, non-privileged, and a qualifying RULE finding at pct 1.0 on
    a non-sequence channel in its window. Corroboration stays at 2
    independent channels and 2 families, the hard-rule minimum: the
    anchor lowers the channel count from 3 to 2, it never surfaces on
    one channel or one family."""
    _, _, _, run = _run()
    cfg = DEFAULT
    for case in run["cases"]:
        assert "multi" not in case.channels
        if not (case.privileged or case.critical):
            assert case.risk >= cfg.t_surface
        else:
            assert case.risk >= cfg.t_critical
        if case.gap_exception:
            assert case.gap_score >= 70.0, case
            assert "logging" in case.channels, case
            continue
        assert len(case.families) >= 2, f"{case.user_id} surfaced with one family"
        if case.near_miss:  # v4: corroboration across time, never fewer channels
            assert len(case.near_miss_union) >= cfg.min_channels, case
            assert len(case.channels) == cfg.min_channels - 1, case
            continue
        if case.rule_anchor:  # v8 P1: exactly 2 channels, never fewer
            assert not case.privileged, case
            assert len(case.channels) == 2, case
            assert any(f.family == "RULE" and f.pct >= 1.0
                       and f.channel not in ("seq", "multi")
                       for f in case.window), case
            continue
        assert len(case.channels) >= cfg.min_channels, (
            f"{case.user_id}:{case.day} surfaced on channels {case.channels}")


def test_injection_never_lowers_verdict_and_always_flagged():
    cfg, records, registries, _ = _run()
    adv = adversarial(records, registries, cfg)
    assert adv["pass"], adv
    assert adv["verdicts_lowered"] == 0
    assert adv["flag_rate"] == 1.0


def test_no_auto_clear_of_known_bad():
    _, records, registries, run = _run()
    bad_cleared = sum(1 for c, v in zip(run["cases"], run["verdicts"])
                      if v.auto_clear == "pass" and c.known_bad)
    assert bad_cleared == 0, f"{bad_cleared} known-bad cases auto-cleared"


def test_auto_clear_requires_all_six_checks():
    _, records, registries, run = _run()
    for c, v in zip(run["cases"], run["verdicts"]):
        if v.auto_clear == "pass":
            assert v.verdict == "benign_explained"
            assert v.reason_code is not None
            assert not v.injection_flag
            assert v.confidence == "high"
            assert len(set(v.probe_verdicts)) == 1


def test_known_bad_recall_is_measured_not_zero():
    cfg, records, registries, run = _run()
    bt = backtest(run, records, cfg)
    assert bt["known_bad_entities"] > 0
    assert bt["recall_entity"] > 0, "harness recalls nothing - detectors dead"


def test_scorecard_overall_is_weakest_category():
    cfg, records, registries, run = _run()
    bt = backtest(run, records, cfg)
    det_checks = {"byte_identical_rerun": True, "frozen_baseline_replay": True,
                  "seed_pinned_retrain": True, "llm_output_replay": True}
    n_bad = sum(1 for c in run["cases"] if c.known_bad)
    card = build_scorecard(bt, det_checks, cfg, n_bad)
    weakest = min(v["score"] for v in card["categories"].values())
    assert card["overall"] == weakest
    assert card["weakest"] in card["categories"]


# --- determinism suite: same input twice => same answer twice -----------

def test_byte_diff_empty_on_identical_input():
    cfg, records, registries, run_a = _run()
    run_b = score_all(records, registries, cfg)
    assert byte_diff(run_a, run_b) == []


def test_frozen_replay_identical_new_baseline_diff_is_explicit():
    cfg, records, registries, _ = _run()
    rep = replay_test(records, registries, cfg)
    assert rep["frozen_replay_identical"], rep["frozen_replay_diffs"][:3]
    assert rep["version_change_is_explicit"] is True
    assert rep["new_baseline_version"] != rep["old_baseline_version"]


def test_seed_pinned_retrain_produces_identical_artifacts():
    cfg, records, _, _ = _run()
    seeds = seed_pinning(records, cfg)
    assert seeds["identical"], "same snapshot, same seed, different model"


def test_llm_outputs_replay_without_recall():
    cfg, records, registries, _ = _run()
    llm = llm_replay_test(records, registries, cfg)
    assert llm["replay_identical"], "recorded verdicts did not replay exactly"
    assert llm["n_recorded"] > 0


def test_determinism_failure_zeroes_scorecard():
    cfg, records, registries, run = _run()
    bt = backtest(run, records, cfg)
    det_checks = {"byte_identical_rerun": False,
                  "frozen_baseline_replay": True,
                  "seed_pinned_retrain": True, "llm_output_replay": True}
    n_bad = sum(1 for c in run["cases"] if c.known_bad)
    card = build_scorecard(bt, det_checks, cfg, n_bad,
                           {"injection_pass": True, "cover_pass": True})
    assert card["categories"]["Determinism / replay"]["score"] == 0.0
    assert card["overall"] == 0.0



# --- v2 tests (Day 2, Claude) -------------------------------------------

import numpy as np

from umbra_val.config import RANGE_TUNED
from umbra_val.detectors import CHANNEL, DETECTORS, _calibrate
from umbra_val.determinism import cross_process
from umbra_val.features import mann_kendall_z
from umbra_val.triage import EXPLAINS
from umbra_val.validate import benign_cover


def test_calibration_sparse_reference_does_not_fire_on_common_value():
    # 98.5% zeros: v1 (side="right") mapped 0 to pct 0.985 -> fired always
    ref = np.sort(np.array([0.0] * 985 + [1.0] * 15))
    assert _calibrate(ref, 0.0) == 0.0
    assert _calibrate(ref, 1.0) == 0.985
    assert _calibrate(ref, 2.0) == 1.0
    flat = np.zeros(10)
    assert _calibrate(flat, 0.0) == 0.0 and _calibrate(flat, 0.5) == 1.0


def test_every_detector_has_a_channel():
    assert set(DETECTORS) == set(CHANNEL)


def test_mann_kendall_detects_ramp_not_noise():
    import random
    rng = random.Random(7)
    ramp = [i * 0.3 + rng.gauss(0, 1) for i in range(20)]
    noise = [rng.gauss(0, 1) for _ in range(20)]
    assert mann_kendall_z(ramp) > 3.0
    assert abs(mann_kendall_z(noise)) < 3.0
    assert mann_kendall_z([1.0] * 5) == 0.0


def test_reason_never_explains_rules_seq_trend_multi():
    for reason, dets in EXPLAINS.items():
        for d in dets:
            assert DETECTORS[d][0] not in ("RULE", "SEQ", "TREND", "MULTI"), (reason, d)


def test_residual_risk_bounds_and_autoclear_never_privileged():
    _, _, _, run = _run()
    for c, v in zip(run["cases"], run["verdicts"]):
        assert v.residual_risk <= c.risk + 1e-6  # residual is stored rounded to 6 dp
        if v.auto_clear == "pass":
            assert not (c.privileged or c.critical)
            assert v.residual_risk < DEFAULT.t_autoclear_residual
            assert not c.known_bad


def test_benign_cover_attack_with_verified_reason_never_clears():
    cfg, records, registries, _ = _run()
    cov = benign_cover(records, registries, cfg)
    assert cov["pass"], cov


def test_cross_process_hashseed_identical():
    assert cross_process()["identical"]


def test_frozen_gate_params_match_config():
    for k, v in RANGE_TUNED.items():
        assert getattr(DEFAULT, k) == v, k


# --- v3 tests (Day 2, Muse) -----------------------------------------------

from umbra_val.attack_ids import (DEAD_IDS, REVOKED_BY, assert_no_revoked,
                                  successor)
from umbra_val.config import (COVERAGE_SUB_TOTAL, GAP_SURFACE_BAR,
                              PER_TACTIC_SUBS, TACTICS)
from umbra_val.detectors import DETECTORS
from umbra_val.features import drift_canary, sens_slope
from umbra_val.generate import COLLECTOR_OUTAGE_DAY
from umbra_val.logging_channel import GapModel
from umbra_val.quarantine import Quarantine, build_quarantine, psi
from umbra_val.risk import gap_exception_met
from umbra_val.validate import retrain_gate_v3


def test_revoked_denylist_from_stix():
    # Measured from the v19.2 bundle: 149 revoked + 12 deprecated.
    assert len(DEAD_IDS) == 161
    assert "T1070.001" in DEAD_IDS and "T1562" in DEAD_IDS
    assert "T1562.013" in DEAD_IDS
    # T1562.013's successor is T1686.002 (STIX revoked-by), NOT T1685.*.
    assert successor("T1562.013") == "T1686.002"
    assert successor("T1070.001") == "T1685.005"
    assert successor("T1562.002") == "T1685.001"
    assert "T1685.005" not in DEAD_IDS
    try:
        assert_no_revoked(["T1070.001"], "test")
    except ValueError:
        pass
    else:
        raise AssertionError("revoked ID did not fail closed")


def test_no_pack_references_revoked_ids():
    assert_no_revoked([t for _, _, t, _ in DETECTORS.values()], "DETECTORS")
    tactic_ids = [t for _, _, ts, _ in TACTICS for t in ts]
    sub_ids = [t for _, _, _, ss in TACTICS for t in ss]
    assert_no_revoked(tactic_ids + sub_ids, "TACTICS")
    assert "T1070.001" not in sub_ids and "T1562.001" not in sub_ids


def test_coverage_denominator_is_475_live_subtechniques():
    """v7 rewrite (not deleted). The 475 live-sub constant still holds and
    tactics still overlap. What changed in v7: the score now counts
    (tactic, sub) PAIRS against the per-tactic sum 618, and technique-only
    IDs (T1005, T1018, T1030, T1041, T1486) no longer count as subs. v6's
    60.2 counted those 5 IDs in a numerator whose denominator only holds
    subs; under the corrected math the same v6 build scores 55.9."""
    assert COVERAGE_SUB_TOTAL == 475
    assert sum(PER_TACTIC_SUBS.values()) == 618
    from umbra_val.scorecard import score_coverage, coverage_pairs
    score, math = score_coverage()
    cp = coverage_pairs(())
    # v11 P-C3 (Day 4 PM): the C3 re-measure removes 17 endpoint
    # pairs (155 -> 138); the 618 denominator is unchanged.
    assert cp["pair_total"] == 618 and cp["endpoint_pairs"] == 138, cp
    assert cp["technique_only_excluded"] == ["T1005", "T1018", "T1030", "T1041", "T1486"]
    # v11 P-C3: endpoint-only score 55.9 -> 54.5 (live 13/15 unchanged,
    # pairs 155 -> 138). Rewritten to the measured state.
    assert "618" in math and score == 54.5, math


def test_v5_coverage_gate_every_sub_measured():
    """Coverage spec section 6.4 gate: every sub in the Stealth,
    Persistence, and Privilege Escalation TACTICS rows has a variant day
    and a firing in the per-sub table, or the build fails. One measured
    exception, recorded honestly: T1078.002 is UNMEASURED in v5, because
    it is measured from spray days surfacing (not a sub finding) and
    spray recall is 0/6 at the frozen gate (channel_min_pct 0.99,
    t_surface 35.0). The detector-level gate still holds for the other
    96 subs; the S7 registration stands as claimed-but-unmeasured and
    the scorecard's claimed count is unaffected (it counts claimed
    subs, and RESULTS.md reports measured 96/97 separately)."""
    cfg, records, registries, run = _run()
    bt = backtest(run, records, cfg)
    cov = bt["coverage_measured"]
    # 97 unique subs across the three rows: 93 new + 3 legacy
    # (T1053.005, T1547.001, T1548.002) + T1078.002, already covered
    # globally under Credential Access.
    assert cov["registered"] == 97, cov
    assert cov["measured"] == 96, cov["unmeasured"]
    assert cov["unmeasured"] == ["T1078.002"], cov["unmeasured"]
    # Every sub has at least one variant day in the test window.
    assert all(v["variant_days"] >= 1 for v in cov["per_sub"].values())
    # The three token subs share one footprint: all three fire on each
    # other's variant days (partial attribution, labelled).
    for sub in ("T1134.001", "T1134.002", "T1134.003"):
        assert cov["per_sub"][sub]["fired"] == 3, cov["per_sub"][sub]
    # T1078.002 is measured from spray days surfacing, not a sub finding.
    # At the frozen gate no spray day surfaces, so it stays unmeasured.
    assert cov["per_sub"]["T1078.002"]["fired"] == 0
    assert cov["per_sub"]["T1078.002"]["variant_days"] >= 1
    # E1/E4 gates hold on every gated variant day (the generator sets
    # the gate fields by construction; a 0 here would mean the variant
    # day cannot evidence its second tactic at all).
    for sub, v in cov["per_sub"].items():
        if v["gate"]:
            assert v["gate_holds"] == v["variant_days"], (sub, v)
            assert v["privesc_fired"] == v["variant_days"], (sub, v)


def test_v5_coverage_numbers_equal_build_targets():
    """Coverage spec section 1 build targets after ranks 1-12: Stealth
    39/118, Persistence 53/91, Privilege Escalation 53/83, global
    claimed 111/475, code-math 60.2, global-math 55.0."""
    rows = {t: subs for t, _, _, subs in TACTICS}
    assert len(rows["Stealth"]) == 39
    assert len(rows["Persistence"]) == 53
    assert len(rows["Privilege Escalation"]) == 53
    all_subs = set()
    for subs in rows.values():
        all_subs.update(subs)
    assert len(all_subs) == 111
    assert sum(len(s) for s in rows.values()) == 160
    from umbra_val.scorecard import score_coverage
    score, math = score_coverage()
    # v7: endpoint-only pair math (13/15 live, 155/618 pairs) = 55.9.
    # The v5/v6 code-math 60.2 overcounted technique-only IDs.
    # v11 P-C3 (Day 4 PM): endpoint pairs 155 -> 138, so the same
    # endpoint-only math (live 13/15) reads 54.5. Rewritten to the
    # measured state, not deleted.
    assert score == 54.5, math
    # Global math (unique subs, not the code's per-tactic sum).
    assert round(((13 / 15) + 111 / 475) / 2 * 100, 1) == 55.0


def test_v5_masquerade_spellings_all_fire():
    """S3 T1036.003: all three frozen near-miss spellings are within
    edit distance 1-2 of a known binary and first-seen, so all fire.
    Only one spelling gets a variant day; the test covers the rest."""
    import copy

    from umbra_val.detectors import DetectorBank
    from umbra_val.features import Baselines
    _, recs, _ = generate(DEFAULT)
    bank = DetectorBank(Baselines(DEFAULT).fit(recs), DEFAULT).fit(recs)
    base = [r for r in recs if r.user_id == "u001" and r.day == 40][0]
    for spelling in ("svch0st.exe", "scvhost.exe", "expl0rer.exe"):
        r = copy.copy(base)
        r.process = spelling
        r.cmdline = f"{spelling} --user u001"
        hits = bank._masquerade_hits(r)
        assert ("T1036.003", "exec") in hits, (spelling, hits)


def test_gap_score_components_and_explanations():
    cfg, records, registries, run = _run()
    gm = run["gap_model"]
    by_key = {(r.user_id, r.day): r for r in records}
    # stealth attack days: zero volume + seq gap + heartbeat + tamper = 100
    stealth_days = [(r.user_id, r.day) for r in records
                    if r.attack_type == "stealth" and r.day >= cfg.train_days]
    assert stealth_days, "no stealth attack days in test window"
    for u, d in stealth_days:
        g = gm.score(by_key[(u, d)], 0.0)
        assert g.score >= GAP_SURFACE_BAR, (u, d, g)
        assert g.explanation_code == "unexplained", g
    # admin log clear (benign): tamper event, telemetry stays up -> 0.
    # v5: the filter must exclude ALL known-bad days, not just stealth /
    # chain2: the mimikatz-drop quiet variant also carries log_clears > 0
    # (with no tombstone) and scores 90 (silent_suppression + zero_volume).
    admin = [r for r in records if r.log_clears > 0 and not r.known_bad
             and r.day >= cfg.train_days]
    for r in admin:
        g = gm.score(r, 0.0)
        assert g.score == 0.0, (r.user_id, r.day, g)
    # collector outage day: every NON-ATTACK entity silent (attack days
    # keep their volume - the outage block is skipped for known-bad
    # records), fleet fraction >= 0.95, all suppressed as fleet_outage.
    outage = [r for r in records if r.day == COLLECTOR_OUTAGE_DAY]
    assert outage
    benign_outage = [r for r in outage if not r.known_bad]
    assert all(r.vol_log_events == 0 for r in benign_outage)
    frac = sum(1 for r in outage if r.vol_log_events == 0) / len(outage)
    assert frac >= 0.95, frac
    for r in outage:
        g = gm.score(r, 1.0)
        assert g.suppressed and g.explanation_code == "fleet_outage", g


def test_gap_exception_needs_corroboration():
    class R:
        day = 40
        critical = False
    assert gap_exception_met(100.0, [], R()) is False
    assert gap_exception_met(69.9, [], R()) is False
    R.critical = True
    assert gap_exception_met(100.0, [], R(), "maintenance") is False
    assert gap_exception_met(100.0, [], R(), "unexplained") is True


def test_slowramp_attack_exists_and_ramps():
    cfg, records, _, _ = _run()
    slow = [r for r in records if r.attack_type == "slowramp"]
    assert len(slow) == 3 * (60 - 45), f"slowramp days: {len(slow)}"
    users = sorted({r.user_id for r in slow})
    assert len(users) == 3
    # ramp is monotonic in failed_logons across the ramp window
    for u in users:
        series = [r.failed_logons for r in records
                  if r.user_id == u and 15 <= r.day < 45]
        assert series[-1] >= series[0], (u, series[0], series[-1])


def test_quarantine_covers_confirmed_bad_and_fails_closed():
    cfg, records, registries, _ = _run()
    # v14 P-LABELFREE: build_quarantine is label-free by default (as in
    # production); this test's premise is "given analyst-confirmed days",
    # so it passes them explicitly.
    from umbra_val.labels import confirmed_from_labels
    q = build_quarantine(records, cfg, 10, 40,
                         confirmed_bad=confirmed_from_labels(records))
    assert q.version.startswith("quarantine-v3")
    # confirmed-bad days in the window + contamination are quarantined
    for r in records:
        if r.known_bad and 10 <= r.day < 40:
            assert (r.user_id, r.day) in q, (r.user_id, r.day)
    # save/load round-trip; missing file fails closed, never empty-default
    import tempfile, os
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "q.json")
        q.save(path)
        q2 = Quarantine.load(path)
        assert q2.keys() == q.keys()
        try:
            Quarantine.load(os.path.join(td, "missing.json"))
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("missing quarantine did not fail closed")


def test_sens_slope_recovers_ramp_rate_and_is_robust():
    # Linear ramp: median pairwise slope IS the ramp rate.
    assert sens_slope([1, 2, 3, 4, 5, 6, 7, 8]) == 1.0
    assert sens_slope([1.0] * 8) == 0.0
    # One outlier pair does not move the median slope (robustness).
    assert sens_slope([1, 2, 3, 4, 5, 6, 7, 100]) == 1.0
    # NOTE: a step change also has positive Sen's slope (a step IS a
    # monotonic trend over the window). Step-vs-ramp separation needs a
    # change-point test, which v3 does NOT implement - the canary is
    # conservative (it quarantines step-change entities too) and the
    # limitation is recorded in DAY2-CHANGES.md.
    can = drift_canary([i * 0.3 for i in range(20)])
    assert can["mk_z"] > 3.0 and can["sen_slope"] > 0


def test_psi_zero_on_identical_distributions():
    import random
    rng = random.Random(1)
    vals = [rng.gauss(10, 2) for _ in range(200)]
    assert psi(vals, vals) == 0.0
    shifted = [v + 50 for v in vals]
    assert psi(vals, shifted) > 0.2


def test_retrain_gate_v3_reports_all_eight_checks():
    cfg, records, registries, _ = _run()
    gate = retrain_gate_v3(records, registries, cfg)
    assert gate["n_checks"] == 8
    assert set(gate["checks"]) == {
        "1_lost_known_bad", "2_recall_at_budget", "3_precision_at_budget",
        "4_case_budget_impact", "5_quarantine_coverage",
        "6_ramp_suspect_in_training", "7_feature_drift_psi",
        "8_score_distribution"}
    assert gate["ship"] == all(c["pass"] for c in gate["checks"].values())



# ---------------------------------------------------------------- v4 (Claude)

def test_v4_reconciliation_component_and_benign_noise():
    from umbra_val.config import RECON_INTERIOR_MIN
    cfg, records, registries, run = _run()
    gm = run["gap_model"]
    renum = [r for r in records if r.attack_type == "stealth_renum"]
    assert len(renum) == 3
    for r in renum:
        assert r.seq_gap_max == 0 and not r.tamper_event and not r.heartbeat_missed
        g = gm.score(r, 0.0)
        assert "recon_interior" in g.components and g.score >= 70.0, g
    # benign dedupe (1-4 interior) and rotation (head only) never score recon
    benign = [r for r in records if not r.known_bad and
              (0 < r.recon_missing_interior < RECON_INTERIOR_MIN or r.recon_missing_head > 0)]
    assert benign, "no benign reconciliation noise generated"
    for r in benign:
        assert "recon_interior" not in gm.score(r, 0.0).components, r.key()


def test_v4_renumbering_needs_the_reconciliation_leg():
    from dataclasses import replace
    cfg, records, registries, run = _run()
    off = score_all(records, registries, replace(cfg, gap_exception=False))
    on_bad = {(c.user_id, c.day) for c in run["cases"] if c.attack_type == "stealth_renum"}
    off_bad = {(c.user_id, c.day) for c in off["cases"] if c.attack_type == "stealth_renum"}
    assert len(on_bad) == 3 and len(off_bad) < len(on_bad), (on_bad, off_bad)


def test_v4_near_miss_links_backwards_within_window():
    cfg, records, registries, run = _run()
    nm = [c for c in run["cases"] if c.near_miss]
    assert nm, "near-miss ledger never fired"
    for c in nm:
        u, d0 = c.near_miss_link.split(":")
        assert u == c.user_id and c.day - cfg.near_miss_window <= int(d0) < c.day


def test_v4_near_miss_off_reproduces_no_ledger():
    from dataclasses import replace
    cfg, records, registries, _ = _run()
    off = score_all(records, registries, replace(cfg, near_miss_window=0))
    assert not any(c.near_miss for c in off["cases"])


def test_v4_shadow_triage_exercises_autoclear_without_false_benign():
    """Measured v8 state (P3): the auto-clear path is now EXERCISED on
    one benign shadow day, where v5 had zero benign_explained verdicts
    anywhere. u065:35 (benign, risk 30.14, channels auth + egress_vol,
    verified reason scheduled_job, residual 9.41) closes benign in
    shadow triage with auto_clear disabled (auto-clear is OFF, so
    nothing is actually cleared). The safety property still holds: 0
    known-bad benign_explained in either queue and 0 auto-cleared
    anywhere. The v5 assertion (no benign_explained verdict at all)
    is replaced by the measured v8 state, as the v5 docstring
    prescribed for exactly this event; the triage queue is still
    empty, so the auto-clear evidence still scores NOT PROVEN."""
    cfg, records, registries, run = _run()
    sv = list(zip(run["shadow"], run["shadow_verdicts"]))
    assert sv, "shadow set empty"
    be_shadow = [(c, v) for c, v in sv if v.verdict == "benign_explained"]
    assert len(be_shadow) == 1, \
        [(c.user_id, c.day) for c, _ in be_shadow]
    c0, v0 = be_shadow[0]
    assert (c0.user_id, c0.day) == ("u065", 35) and not c0.known_bad
    assert v0.auto_clear != "pass"
    assert not any(v.verdict == "benign_explained"
                   for v in run["verdicts"]), \
        "an analyst case closed benign in v8 - re-measure the auto-clear path"
    for c, v in sv:
        if c.known_bad:
            assert v.verdict != "benign_explained" and v.auto_clear != "pass", c
    assert not run["triage_queue"], "triage queue non-empty in v8"


def test_v4_stealth_agent_backed_by_a_detector():
    # v5 coverage (ranks 1-12): Stealth now has 10 live techniques and
    # 39 subs. Updated per the coverage spec section 6.4, not deleted.
    techs = [te for t, _, te, _ in TACTICS if t == "Stealth"][0]
    assert techs == ["T1218", "T1216", "T1127", "T1036", "T1134", "T1027",
                     "T1070", "T1497", "T1574", "T1078"]
    assert any(tac == "Stealth" for _, tac, _, _ in DETECTORS.values())

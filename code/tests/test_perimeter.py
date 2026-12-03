"""v7 perimeter source (Reconnaissance, Resource Development and the
network-visible half of Initial Access / C2 / Exfiltration). Every
number asserted here was measured on the frozen gate; none is a target."""
import os
import subprocess
import sys
from functools import lru_cache

from umbra_val import perimeter as P
from umbra_val.config import DEFAULT

SEED, RANGE = DEFAULT.seed, DEFAULT.range_seed


@lru_cache(maxsize=None)
def _run(seed=SEED):
    return P.run_world(seed)


def _real_rows(bt):
    return [r for r in bt["campaigns"] if r["sub"] != "ADV"]


def test_every_variant_is_its_own_synthetic_attack():
    rows = _real_rows(_run()["backtest"])
    assert sum(len(v) for v in P.VARIANTS.values()) == 109
    assert len(rows) == 109 and len({r["sub"] for r in rows}) == 35
    # one campaign per (sub, variant); each has >= 1 known-bad test day
    assert len({(r["sub"], r["variant"]) for r in rows}) == 109
    assert all(r["bad_days"] >= 1 for r in rows)


def test_frozen_gate_replays_from_range_world():
    t = P.tune_perimeter(RANGE)
    assert t["grid_hash"] == P.PERIM_GRID_HASH
    assert {k: t["best"][k] for k in P.PERIM_GATE} == P.PERIM_GATE


def test_identical_rerun_and_cross_process_hashseed():
    h1 = P.results_hash(P.run_world(SEED))
    h2 = P.results_hash(P.run_world(SEED))
    assert h1 == h2
    code = ("import sys; sys.path.insert(0, '.'); from umbra_val import perimeter as P; "
            f"print(P.results_hash(P.run_world({SEED})))")
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    outs = set()
    for hs in ("0", "1", "4242"):
        env = dict(os.environ, PYTHONHASHSEED=hs)
        outs.add(subprocess.run([sys.executable, "-c", code], cwd=here, env=env,
                                capture_output=True, text=True, check=True).stdout.strip())
    assert outs == {h1}


def test_corroboration_is_never_waived():
    # Day 5 AM P-R7B (SHIPPED): anchor cases have 1 channel by design
    # (need=1 when a qualifying RULE finding anchors on a campaign-bound
    # channel). The invariant that shipping changes is the channel count
    # for anchor cases only: every case still needs >= 2 families and the
    # risk bar, and a non-anchor case still needs >= min_channels
    # channels. Anchor cases are exactly the 1-channel cases (28 measured
    # on the scored world, seed 20261130); the channel allowlist itself
    # is pinned by tests/test_r7_perimeter_anchor.py.
    cases = _run()["cases"]
    one_channel = [c for c in cases if len(c["channels"]) == 1]
    assert len(one_channel) == 28
    for c in cases:
        assert len(c["families"]) >= 2 and c["risk"] >= P.PERIM_GATE["t_surface"]
        assert len(c["channels"]) >= 1
        if len(c["channels"]) < P.PERIM_GATE["min_channels"]:
            assert len(c["channels"]) == 1


def test_measured_floors():
    # Day 4 P2 (span S=3 frozen, coordinator decision: S=3 beats the
    # no-limit baseline on precision with recall fully held; see the
    # frozen-constant comment in perimeter.py): precision 0.833 -> 0.889,
    # cases/day 3.2 -> 3.0, recall 0.651 and non-lone 0.893 both held.
    # The FP gain is 16 untagged cases -> 10 on the scored world. The
    # literal max-precision reading would pick S=1 (0.962 / 0.615 /
    # 0.840); those numbers are recorded in ws-p2/SUMMARY.md.
    # Day 5 AM P-R7B (SHIPPED): the perimeter RULE anchor is ON, so the
    # scored-world floors move to precision 0.839, cases/day 3.93,
    # recall 0.826, non-lone 1.000 (measured on seed 20261130; see
    # RESULTS-R7B.md in day5-am-work/scratch-r7b/). The anchor adds 28
    # one-channel cases; false-benign stays 0.
    bt = _run()["backtest"]
    assert bt["false_benign"] == 0
    assert bt["precision_day"] == 0.839 and bt["cases_per_day"] == 3.93
    assert bt["recall_campaign"] == 0.826 and bt["recall_campaign_non_lone"] == 1.000
    assert bt["llm_calls_per_case"] == 0.0


def test_claim_rule_and_unclaimed_single_sensor_subs():
    # Day 4 P2 (span S=3 frozen): claimed and robust stay 32/32; the
    # S=1 numbers (31/30, T1588.004 unclaimed) are recorded in
    # ws-p2/SUMMARY.md and do not apply at S=3.
    # Day 5 AM P-R7B (SHIPPED): the anchor surfaces the three previously
    # unclaimed single-sensor subs, so claimed and robust are 35/35 and
    # nothing is unclaimed (measured on seed 20261130).
    cov = P.coverage(_run()["backtest"])
    for s, p in cov["per_sub"].items():
        assert (s in cov["claimed"]) == (p["recalled_with_sub"] >= 1)
    assert len(cov["claimed"]) == 35 and len(cov["robust"]) == 35
    assert cov["unclaimed"] == []


def test_lone_variants_surface_only_with_independent_evidence():
    """The 34 lone variants are single-sensor attacks. 15 surface under
    the Day 5 AM P-R7B shipped anchor (was 4); each one because the
    attacker's /24 or host was first-seen or beaconing on a second,
    independent channel, or because a qualifying RULE finding anchors
    it on a campaign-bound channel (mail / proxy / CT)."""
    r = _run()
    lone = [x for x in _real_rows(r["backtest"]) if x["variant"] == "lone"]
    assert len(lone) == 34 and sum(x["recalled"] for x in lone) == 15


def test_adversarial_mimic_and_twin_surface_and_are_not_explained_away():
    adv = _run()["backtest"]["adversarial"]
    assert {a["campaign"] for a in adv} == {"ADV:pentest_mimic", "ADV:sim_twin"}
    assert all(a["recalled"] for a in adv)


def test_holdouts_pass_floors():
    for hs in (20261201, 20261202, 20261203):
        bt = P.run_world(hs)["backtest"]
        assert bt["false_benign"] == 0
        assert bt["precision_day"] >= 0.30
        assert bt["cases_per_day"] <= P.PERIM_DAILY_BUDGET


# --- Day 4 P2: co-occurrence span ---------------------------------------
# Synthetic findings, built directly: _f is one qualifying finding
# (pct 1.0, weight 2.0 -> 20 risk points undecayed, so two channels clear
# the t_surface 20 bar and the only thing that can block a case is the
# span). build_cases takes findings directly and never touches `world`
# except as a placeholder, so {} is enough here.

def _f(det, fam, chan, day, key="net:9.9.9.0/24"):
    return P.PFinding(det, fam, chan, "Reconnaissance", "T1595.001",
                      1.0, 2.0, day, key, 1.0)


def _gate(span):
    return {"t_surface": 20.0, "min_channels": 2, "channel_min_pct": 0.95,
            "span_days": span}


def test_span_two_channels_eight_days_apart_do_not_corroborate_at_s7():
    # A window can never hold findings 8 days apart (it is (day-7, day]),
    # so this is a _risk-level test: the span is evaluated on the finding
    # days themselves, not on window membership.
    fs = [_f("A", "VOL", "net", 30), _f("B", "RULE", "dns_auth", 38)]
    score, fams, chans = P._risk(fs, 38, _gate(7))
    assert score >= 20.0  # risk clears the bar; only the span blocks
    assert len(chans) < 2
    _, _, chans_none = P._risk(fs, 38, _gate(None))
    assert chans_none == {"net", "dns_auth"}


def test_span_boundary_exactly_s_days_corroborates():
    # Net day 30 + DNS day 37 is exactly 7 days apart: corroborates at S=7.
    fs = [_f("A", "VOL", "net", 30), _f("B", "RULE", "dns_auth", 37)]
    _, _, chans = P._risk(fs, 37, _gate(7))
    assert chans == {"net", "dns_auth"}
    # Same pair at S=6 does not.
    _, _, chans6 = P._risk(fs, 37, _gate(6))
    assert len(chans6) < 2


def test_span_same_day_corroboration_unaffected():
    findings = {("net:9.9.9.0/24", 40): [_f("A", "VOL", "net", 40),
                                          _f("B", "RULE", "dns_auth", 40)]}
    for span in (1, None):
        cases = P.build_cases({}, findings, _gate(span))
        assert len(cases) == 1 and cases[0]["key"] == "net:9.9.9.0/24"


def test_span_train_window_corroboration_blocked_when_outside_s():
    # Net finding on train day 29, DNS blip on test day 35 (span 6, the
    # shape of Claude r2 6.4: "day 28 corroborating day 32"). At S=3 the
    # train-window blip cannot corroborate; at S=7 it can.
    findings = {("net:9.9.9.0/24", 29): [_f("A", "VOL", "net", 29)],
                ("net:9.9.9.0/24", 35): [_f("B", "RULE", "dns_auth", 35)]}
    assert P.build_cases({}, findings, _gate(3)) == []
    cases = P.build_cases({}, findings, _gate(7))
    assert len(cases) == 1 and cases[0]["day"] == 35


def test_span_boundary_exactly_s_days_in_build_cases():
    # Net day 30 + DNS day 33: exactly S=3 apart corroborates, S=2 does not.
    findings = {("net:9.9.9.0/24", 30): [_f("A", "VOL", "net", 30)],
                ("net:9.9.9.0/24", 33): [_f("B", "RULE", "dns_auth", 33)]}
    assert len(P.build_cases({}, findings, _gate(3))) == 1
    assert P.build_cases({}, findings, _gate(2)) == []


def test_span_grid_freezes():
    # Coordinator decision: the frozen span is 3 (recall-held pick), not
    # the literal max-precision pick 1; see the frozen-constant comment
    # in perimeter.py. The grid hash is over the rows, so it is the same
    # for either pick.
    t = P.tune_span(RANGE)
    assert t["grid_hash"] == P.PERIM_SPAN_GRID_HASH
    assert t["best"] == P.PERIMETER_COOCCURRENCE_SPAN_DAYS == 3
    assert t["span7_equals_no_limit"] is True


def test_span_seven_reproduces_no_limit_on_range_world():
    world = P.generate_perimeter(RANGE)
    findings = P.score_findings(world)
    a = {(c["key"], c["day"]) for c in
         P.build_cases(world, findings, dict(P.PERIM_GATE, span_days=7))}
    b = {(c["key"], c["day"]) for c in
         P.build_cases(world, findings, dict(P.PERIM_GATE, span_days=None))}
    assert a == b

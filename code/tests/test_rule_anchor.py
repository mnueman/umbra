"""Tests for the v8 P1 RULE-anchored 2-channel rule (prereg-v8.md P1).

These test the INVARIANTS of the rule, not the tuned numbers: the anchor
fires only with a qualifying RULE hit at pct 1.0 on a non-sequence
channel, only on exactly 2 channels, only for non-privileged entities,
only above the risk bar, and only when the anchor finding and the second
channel's evidence have disjoint root ancestry (research B6). A test that
asserts a specific recall would be testing the synthetic data, not the
system; the harness measures recall, the tests guard the guarantees.
"""

import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from umbra_val.config import DEFAULT
from umbra_val.detectors import Finding
from umbra_val.generate import generate
from umbra_val.risk import (RULE_ANCHOR_QUALIFYING,
                            RULE_ANCHOR_TWIN_VERDICTS, ancestry_disjoint,
                            finding_ancestry, rule_anchor_met)
from umbra_val.validate import backtest, score_all

CFG_ON = replace(DEFAULT, rule_anchor_enabled=True)
CFG_ON_NOANC = replace(DEFAULT, rule_anchor_enabled=True,
                       rule_anchor_ancestry_check=False)
CFG_OFF = replace(DEFAULT, rule_anchor_enabled=False)


def _f(det, fam, pct, channel, day=40, tactic="Privilege Escalation"):
    return Finding(detector_id=det, family=fam, tactic=tactic,
                   technique="T1548", pct=pct, weight=1.5, day=day,
                   user_id="u001", channel=channel)


def _window(*findings):
    return list(findings)


def test_anchor_fires_with_qualifying_rule_at_pct_1():
    window = _window(
        _f("rule_uac_bypass_binary", "RULE", 1.0, "elevation"),
        _f("seq_anomaly", "SEQ", 0.99, "seq", tactic="Credential Access"))
    assert rule_anchor_met(window, {"elevation", "seq"}, {"RULE", "SEQ"},
                           50.0, False, False, CFG_ON)


def test_non_qualifying_rule_detectors_do_not_anchor():
    # Every RULE detector with a documented legitimate twin must not
    # anchor, even at pct 1.0 on a non-sequence channel with 2 channels.
    for det in ("rule_lsass_access", "rule_log_clear", "rule_lolbin",
                "rule_accessibility_binary", "rule_masquerade",
                "rule_cmdline_obfuscation"):
        assert det in RULE_ANCHOR_TWIN_VERDICTS, det
        assert not RULE_ANCHOR_TWIN_VERDICTS[det][0], det
        window = _window(
            _f(det, "RULE", 1.0, "proc_access"),
            _f("seq_anomaly", "SEQ", 0.99, "seq",
               tactic="Credential Access"))
        assert not rule_anchor_met(
            window, {"proc_access", "seq"}, {"RULE", "SEQ"},
            50.0, False, False, CFG_ON), det


def test_qualifying_intel_and_recon_anchors_fire():
    for det, channel in (("rule_intel_dest", "intel"),
                         ("rule_log_unreferenced", "logging")):
        assert RULE_ANCHOR_TWIN_VERDICTS[det][0], det
        window = _window(
            _f(det, "RULE", 1.0, channel),
            _f("vol_egress", "VOL", 0.99, "egress_vol",
               tactic="Exfiltration"))
        assert rule_anchor_met(
            window, {channel, "egress_vol"}, {"RULE", "VOL"},
            50.0, False, False, CFG_ON), det


def test_anchor_requires_pct_1_on_the_rule_hit():
    window = _window(
        _f("rule_uac_bypass_binary", "RULE", 0.99, "elevation"),
        _f("seq_anomaly", "SEQ", 0.99, "seq", tactic="Credential Access"))
    assert not rule_anchor_met(window, {"elevation", "seq"},
                               {"RULE", "SEQ"}, 50.0, False, False, CFG_ON)


def test_anchor_requires_non_sequence_channel():
    # No shipped RULE detector sits on "seq"; the guard is tested with a
    # synthetic finding so a future seq-channel RULE detector cannot
    # silently become an anchor.
    window = _window(
        _f("rule_uac_bypass_binary", "RULE", 1.0, "seq"),
        _f("vol_uac", "VOL", 0.99, "elevation"))
    assert not rule_anchor_met(window, {"seq", "elevation"},
                               {"RULE", "VOL"}, 50.0, False, False, CFG_ON)


def test_ancestry_disjoint_enforcement():
    # rule_intel_dest and rare_egress_dest both read the egress
    # destination: two views of one raw fact, not two observations.
    a = _f("rule_intel_dest", "RULE", 1.0, "intel",
           tactic="Command and Control")
    b = _f("rare_egress_dest", "FSR", 0.99, "egress_dest",
           tactic="Exfiltration")
    assert finding_ancestry(a) == {(40, "egress_dest")}
    assert not ancestry_disjoint(a, b)
    window = _window(a, b)
    assert not rule_anchor_met(window, {"intel", "egress_dest"},
                               {"RULE", "FSR"}, 50.0, False, False, CFG_ON)
    # With the ancestry check off (measurement control only) the same
    # pair anchors: the check is what blocks it.
    assert rule_anchor_met(window, {"intel", "egress_dest"},
                           {"RULE", "FSR"}, 50.0, False, False, CFG_ON_NOANC)
    # Same field on different days is different raw telemetry: disjoint.
    b2 = _f("rare_egress_dest", "FSR", 0.99, "egress_dest", day=39,
            tactic="Exfiltration")
    assert ancestry_disjoint(a, b2)
    assert rule_anchor_met(_window(a, b2), {"intel", "egress_dest"},
                           {"RULE", "FSR"}, 50.0, False, False, CFG_ON)
    # Disjoint pair anchors with the check on.
    c = _f("seq_anomaly", "SEQ", 0.99, "seq", tactic="Credential Access")
    uac = _f("rule_uac_bypass_binary", "RULE", 1.0, "elevation")
    assert ancestry_disjoint(uac, c)
    assert rule_anchor_met(_window(uac, c), {"elevation", "seq"},
                           {"RULE", "SEQ"}, 50.0, False, False, CFG_ON)


def test_gap_as_second_channel_is_ancestry_checked():
    # The LOGGING gap can be the second channel's evidence when the
    # anchor sits on another channel: a uac anchor plus a gap on logging
    # anchors, because the gap's evidence (volume, sequence, heartbeat,
    # tamper) is disjoint from the elevation evidence. With no gap day
    # passed, the same window has only one channel and must not anchor.
    uac_window = _window(
        _f("rule_uac_bypass_binary", "RULE", 1.0, "elevation"),
        _f("vol_uac", "VOL", 0.99, "elevation"))
    assert rule_anchor_met(uac_window, {"elevation", "logging"},
                           {"RULE", "VOL"}, 50.0, False, False, CFG_ON,
                           gap_day=40)
    assert not rule_anchor_met(uac_window, {"elevation", "logging"},
                               {"RULE", "VOL"}, 50.0, False, False, CFG_ON,
                               gap_day=None)
    # A log_unreferenced anchor cannot use the gap as its second channel:
    # the rule and the gap recon component read the same interior-missing
    # records, and they share the logging channel anyway.
    assert not rule_anchor_met(
        _window(_f("rule_log_unreferenced", "RULE", 1.0, "logging",
                   tactic="Stealth")),
        {"logging"}, {"RULE"}, 50.0, False, False, CFG_ON, gap_day=40)


def test_two_channel_minimum_still_enforced():
    uac = _f("rule_uac_bypass_binary", "RULE", 1.0, "elevation")
    seq = _f("seq_anomaly", "SEQ", 0.99, "seq", tactic="Credential Access")
    vol = _f("vol_uac", "VOL", 0.99, "elevation")
    # One channel: no anchor.
    assert not rule_anchor_met(_window(uac), {"elevation"}, {"RULE"},
                               50.0, False, False, CFG_ON)
    # Three channels: no anchor (the normal 3-channel gate owns those).
    assert not rule_anchor_met(
        _window(uac, seq, vol), {"elevation", "seq", "files"},
        {"RULE", "SEQ", "VOL"}, 50.0, False, False, CFG_ON)


def test_privileged_entities_do_not_anchor():
    window = _window(
        _f("rule_uac_bypass_binary", "RULE", 1.0, "elevation"),
        _f("seq_anomaly", "SEQ", 0.99, "seq", tactic="Credential Access"))
    assert not rule_anchor_met(window, {"elevation", "seq"},
                               {"RULE", "SEQ"}, 50.0, True, False, CFG_ON)


def test_anchor_requires_risk_bar_and_two_families():
    window = _window(
        _f("rule_uac_bypass_binary", "RULE", 1.0, "elevation"),
        _f("seq_anomaly", "SEQ", 0.99, "seq", tactic="Credential Access"))
    assert not rule_anchor_met(window, {"elevation", "seq"},
                               {"RULE", "SEQ"}, 34.9, False, False, CFG_ON)
    assert not rule_anchor_met(window, {"elevation", "seq"}, {"RULE"},
                               50.0, False, False, CFG_ON)
    assert not rule_anchor_met(window, {"elevation", "seq"},
                               {"RULE", "SEQ"}, 50.0, False, False, CFG_OFF)


def test_anchor_default_is_on_after_day4_ship():
    # Shipped Day 4 (WS-P1) per prereg P1: range recall 0.855 -> 0.867,
    # precision 0.590 -> 0.593, cases/day 8.93 -> 9.00, 0 false-benign.
    assert DEFAULT.rule_anchor_enabled
    assert DEFAULT.rule_anchor_ancestry_check


def test_anchor_cases_carry_the_invariants_on_the_range_world():
    """Integration: on the range world with the rule ON, every
    rule_anchor case has exactly 2 channels, >= 2 families, risk >= the
    bar, is non-privileged, and carries a qualifying RULE finding at pct
    1.0 on a non-sequence channel in its window."""
    cfg = replace(DEFAULT, seed=20261131, rule_anchor_enabled=True)
    _ents, records, regs = generate(cfg)
    run = score_all(records, regs, cfg)
    anchored = [c for c in run["cases"] if c.rule_anchor]
    assert anchored, "expected at least one anchor case on the range world"
    for c in anchored:
        assert not c.privileged
        assert c.risk >= (cfg.t_critical if c.critical else cfg.t_surface)
        assert len(c.channels) == 2
        assert len(c.families) >= 2
        assert any(f.family == "RULE" and f.pct >= 1.0
                   and f.channel not in ("seq", "multi")
                   and f.detector_id in RULE_ANCHOR_QUALIFYING
                   for f in c.window), c
    # And OFF surfaces no anchor case at all.
    cfg_off = replace(DEFAULT, seed=20261131, rule_anchor_enabled=False)
    run_off = score_all(records, regs, cfg_off)
    assert not any(c.rule_anchor for c in run_off["cases"])
    b = backtest(run, records, cfg)
    assert b["false_benign"] == 0

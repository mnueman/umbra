"""Tests for the v11 P-R7 / v13 P-R7B perimeter RULE anchor positive
restriction (prereg-v11.md P-R7, decision D1; prereg-v13.md P-R7B,
decision D12).

A perimeter RULE anchor may fire only on campaign-bound channels:
mail, proxy, CT. P_WAF_VULN and P_TOR never anchor (WAF probes are
internet-wide baseline radiation; Tor exit nodes are shared
infrastructure), and neither does any other non-allowlisted channel
(P_AXFR on dns_auth is the discriminator: it anchors under the R7
exclusion form but not under the positive restriction). These tests use
fabricated windows through build_cases directly, so they guard the
guarantee, not the synthetic data: the harness measures recall and
precision on the range world, the tests guard which channels may anchor.
The final test pins the amended P-R7B criterion on the range world
(seed 20261132): scanner FP in the ON arm must not exceed scanner FP
in the OFF arm on the same world.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from umbra_val.config import (PERIMETER_ANCHOR_CHANNELS,
                              PERIMETER_RULE_ANCHOR_POSITIVE)
from umbra_val.perimeter import (PERIM_GATE, PFinding, backtest,
                                 build_cases, generate_perimeter,
                                 scanner_fps, score_findings)

KEY = "net:203.0.113.99"
DAY = 35

GATE_OFF = dict(PERIM_GATE)
GATE_POSITIVE = dict(PERIM_GATE, rule_anchor=True,
                     anchor_channels=PERIMETER_ANCHOR_CHANNELS)
GATE_EXCLUSION = dict(PERIM_GATE, rule_anchor=True,
                      anchor_exclude=("P_WAF_VULN", "P_TOR"))


def _rule(detector_id, channel, pct=1.0, weight=3.0):
    return PFinding(detector_id=detector_id, family="RULE", channel=channel,
                    tactic="Reconnaissance", sub="T1598.002",
                    pct=pct, weight=weight, day=DAY, key=KEY, raw=1.0)


def _sim(channel="mail", pct=0.96, weight=1.0):
    return PFinding(detector_id="P_MAIL_LOOK", family="SIM", channel=channel,
                    tactic="Reconnaissance", sub="T1598.002",
                    pct=pct, weight=weight, day=DAY, key=KEY, raw=1.0)


def _window(rule_finding, second=None):
    fs = [rule_finding, second or _sim(channel=rule_finding.channel)]
    return {(KEY, DAY): fs}


def _cases(gate, findings):
    return build_cases({}, findings, gate)


def test_allowlist_is_mail_proxy_ct():
    assert PERIMETER_ANCHOR_CHANNELS == ("mail", "proxy", "ct")


def test_flag_on_after_ship_criteria_pass():
    # SHIPPED Day 5 AM (P-R7B): the amended criterion passed on the range
    # re-measurement and all three holdouts passed their floors.
    assert PERIMETER_RULE_ANCHOR_POSITIVE is True


def test_mail_rule_anchors_under_positive():
    assert len(_cases(GATE_POSITIVE, _window(_rule("P_MAIL_INTENT", "mail")))) == 1


def test_ct_rule_anchors_under_positive():
    assert len(_cases(GATE_POSITIVE, _window(_rule("P_DANGLING", "ct")))) == 1


def test_proxy_rule_anchors_under_positive():
    assert len(_cases(GATE_POSITIVE, _window(_rule("P_PX_PAYLOAD", "proxy")))) == 1


def test_waf_rule_does_not_anchor_under_positive():
    assert _cases(GATE_POSITIVE, _window(_rule("P_WAF_VULN", "net"))) == []


def test_tor_rule_does_not_anchor_under_positive():
    assert _cases(GATE_POSITIVE, _window(_rule("P_TOR", "net"))) == []


def test_axfr_dns_auth_does_not_anchor_under_positive():
    # Discriminator vs the exclusion form: dns_auth is not allowlisted.
    assert _cases(GATE_POSITIVE, _window(_rule("P_AXFR", "dns_auth"))) == []


def test_axfr_anchors_under_exclusion_arm():
    # Same window anchors when only WAF and Tor are excluded.
    assert len(_cases(GATE_EXCLUSION, _window(_rule("P_AXFR", "dns_auth")))) == 1


def test_waf_does_not_anchor_under_exclusion_arm():
    assert _cases(GATE_EXCLUSION, _window(_rule("P_WAF_VULN", "net"))) == []


def test_off_gate_never_anchors():
    assert _cases(GATE_OFF, _window(_rule("P_MAIL_INTENT", "mail"))) == []


def test_default_gate_anchors_when_flag_on():
    # With the flag shipped ON, the default gate (gate=None) anchors.
    assert len(_cases(None, _window(_rule("P_MAIL_INTENT", "mail")))) == 1


def test_anchor_still_needs_two_families_and_risk_bar():
    # A lone RULE finding at pct 1.0 is not enough: >= 2 families and
    # risk >= t_surface still apply with the anchor.
    assert _cases(GATE_POSITIVE, {(KEY, DAY): [_rule("P_MAIL_INTENT", "mail")]}) == []


def test_anchor_needs_pct_at_least_0_999():
    assert _cases(GATE_POSITIVE,
                  _window(_rule("P_MAIL_INTENT", "mail", pct=0.998))) == []


def test_positive_arm_is_deterministic():
    findings = _window(_rule("P_MAIL_INTENT", "mail"))
    assert _cases(GATE_POSITIVE, findings) == _cases(GATE_POSITIVE, findings)


def test_amended_criterion_scanner_fp_on_not_above_off():
    # P-R7B amended criterion (prereg-v13.md, decision D12): on range
    # seed 20261132, scanner FP in the ON arm must not exceed scanner FP
    # in the OFF arm on the same world. Measured Day 4 PM and reproduced
    # Day 5 AM: OFF 14, ON 14. The other P-R7 range floors are pinned
    # alongside it (recall >= 0.80, non-lone >= 0.95, precision >= 0.75,
    # cases/day <= 8, false-benign 0). Disclosure: the amendment is
    # post-hoc (the original "at most 13" criterion referenced the wrong
    # seed's baseline); the holdouts are the guard, read once after the
    # amended prereg was hash-pinned (see RESULTS-R7B.md).
    world = generate_perimeter(20261132)
    findings = score_findings(world)
    off = build_cases(world, findings, dict(PERIM_GATE))
    on = build_cases(world, findings, GATE_POSITIVE)
    bt = backtest(world, on)
    assert len(scanner_fps(world, on)) <= len(scanner_fps(world, off))
    assert len(scanner_fps(world, on)) == 14
    assert len(scanner_fps(world, off)) == 14
    assert bt["recall_campaign"] >= 0.80
    assert bt["recall_campaign_non_lone"] >= 0.95
    assert (bt["precision_day"] or 0) >= 0.75
    assert bt["cases_per_day"] <= 8
    assert bt["false_benign"] == 0
    # The shipped default gate (flag ON) must equal the explicit ON gate.
    default_on = build_cases(world, findings, None)
    assert {(c["key"], c["day"]) for c in default_on} == \
        {(c["key"], c["day"]) for c in on}

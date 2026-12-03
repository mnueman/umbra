"""v9 (Claude, Day 4 reply) tests: Execution / Credential Access depth
detectors, the depth world, the CT precursor lead, and depth coverage
pairs. Invariants, not tuned numbers."""

from __future__ import annotations

from types import SimpleNamespace

from umbra_val import exec_cred as ec
from umbra_val import perimeter as P
from umbra_val.config import DEFAULT
from umbra_val.risk import RULE_ANCHOR_QUALIFYING, RULE_ANCHOR_TWIN_VERDICTS
from umbra_val.scorecard import coverage_pairs


def _rec(cmdline, process=None):
    return SimpleNamespace(cmdline=cmdline,
                           process=process or (cmdline.split()[0] if cmdline else ""))


def test_every_variant_matches_its_own_sub():
    for sub, vid, cmd, _tag in ec.variant_rows():
        subs = ec.exec_subs(_rec(cmd)) + ec.cred_subs(_rec(cmd))
        assert sub in subs, (sub, vid, cmd)


def test_variants_do_not_cross_match_other_subs_in_their_table():
    for sub, vid, cmd, _tag in ec.variant_rows():
        rules = ec.EXEC_RULES if sub in ec.EXEC_SUBS else ec.CRED_RULES
        assert ec.match_subs(rules, cmd) == [sub], (sub, vid, cmd)


def test_benign_cmdline_shape_never_matches():
    procs = ["explorer.exe", "outlook.exe", "chrome.exe", "code.exe",
             "powershell.exe", "cmd.exe", "excel.exe", "teams.exe",
             "notepad.exe", "svchost.exe", "psexec.exe", "admin-tool-v2.exe",
             "backup-agent.exe"]
    for p in procs:
        r = _rec(f"{p} --user u042", p)
        assert ec.exec_subs(r) == [] and ec.cred_subs(r) == [], p


def test_argv0_equals_process_on_variant_days():
    # T1036.011 compares argv[0] with the process value; equal by
    # construction so the depth days never cross-fire it.
    for sub, vid, cmd, _tag in ec.variant_rows():
        rec = SimpleNamespace(known_bad=False, attack_type="", process="x",
                              cmdline="", discovery_queries=0, categories=[],
                              powershell=0, new_api=False, api_name="")
        ec._shape(rec, cmd, sub, vid)
        assert rec.cmdline.split()[0] == rec.process
        assert rec.known_bad and rec.attack_type.startswith("dep_")


def test_two_variants_per_sub_minimum():
    for table in (ec.EXEC_VARIANTS, ec.CRED_VARIANTS):
        for sub, vs in table.items():
            assert len(vs) >= 2, sub
            assert len({v[0] for v in vs}) == len(vs), sub


def test_depth_world_is_deterministic():
    a = ec.depth_world(DEFAULT)[2]
    b = ec.depth_world(DEFAULT)[2]
    assert a == b and len(a) == len(ec.variant_rows())


def test_depth_detectors_never_anchor():
    for det in ("rule_interp_exec", "rule_cred_dump"):
        assert det in RULE_ANCHOR_TWIN_VERDICTS
        assert det not in RULE_ANCHOR_QUALIFYING


def test_depth_claims_add_pairs_only_when_claimed():
    base = coverage_pairs(())
    one = coverage_pairs((), ("T1059.003",))
    assert one["pairs"] == base["pairs"] + 1
    assert one["per_tactic"]["Execution"] == base["per_tactic"]["Execution"] + 1
    assert coverage_pairs((), ())["pairs"] == base["pairs"]


def _pf(channel, day, pct=1.0):
    return P.PFinding("X", "RULE", channel, "Resource Development",
                      "T1583.001", pct, 1.0, day, "dom:x.example", 1.0)


def test_ct_lead_allows_ct_before_use_only():
    gate = dict(P.PERIM_GATE, span_days=3, ct_lead_days=6)
    # CT 5 days before the mail use: corroborates with the lead.
    assert P._span_channels([_pf("ct", 40), _pf("mail", 45)], gate) == {"ct", "mail"}
    # Same pair with the lead OFF: too far apart for S=3.
    gate0 = dict(gate, ct_lead_days=0)
    assert len(P._span_channels([_pf("ct", 40), _pf("mail", 45)], gate0)) == 1
    # Reverse order (use first, CT 5 days later) never gets the lead.
    assert len(P._span_channels([_pf("mail", 40), _pf("ct", 45)], gate)) == 1
    # Non-CT pairs keep the S=3 span.
    assert len(P._span_channels([_pf("net", 40), _pf("dns_auth", 45)], gate)) == 1


def test_ct_lead_frozen_value_is_window_minus_one():
    assert P.PERIMETER_CT_LEAD_DAYS == P.WINDOW_DAYS - 1

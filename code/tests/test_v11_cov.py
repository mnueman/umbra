"""v11 P-COV (Day 4 PM) tests: coverage ranks 15-17 (P9, E7, P8).
Invariants, not tuned numbers. The full depth-world measurement runs
in run.py (measured twice, identical rerun); these tests pin the
detector logic, the twin shapes, and the scorecard pair math."""

from __future__ import annotations

from types import SimpleNamespace

from umbra_val import cov1517 as C
from umbra_val.detectors import CHANNEL, DETECTOR_ROOT_EVIDENCE, DETECTORS
from umbra_val.risk import RULE_ANCHOR_TWIN_VERDICTS
from umbra_val.scorecard import coverage_pairs


def _rec(**kw):
    base = dict(auth_dll_load="", parent_process="", tcc_modify=False,
                authorized_keys_write=0, process="notepad.exe",
                powershell=5, file_mods=80, approved_tool=False,
                change_ticket=False)
    base.update(kw)
    return SimpleNamespace(**base)


def test_new_detectors_registered_with_evidence_and_channel():
    for d in ("rule_cov_auth_dll", "rule_cov_parent_spoof", "rule_cov_tcc",
              "rule_cov_ssh_keys", "rule_cov_webshell"):
        assert DETECTORS[d][0] == "RULE"
        assert d in CHANNEL and DETECTOR_ROOT_EVIDENCE[d]
    assert CHANNEL["rule_cov_auth_dll"] == "auth_config"
    assert CHANNEL["rule_cov_parent_spoof"] == "proc_tree"
    assert CHANNEL["rule_cov_tcc"] == "tcc"
    assert CHANNEL["rule_cov_ssh_keys"] == "ssh_keys"
    assert CHANNEL["rule_cov_webshell"] == "files"
    for d in ("rule_cov_auth_dll", "rule_cov_parent_spoof", "rule_cov_tcc",
              "rule_cov_ssh_keys", "rule_cov_webshell"):
        assert RULE_ANCHOR_TWIN_VERDICTS[d][0] is False


def test_auth_dll_every_variant_fires_its_own_sub_only():
    for sub, variants in C.COV_AUTH_VARIANTS.items():
        for _vid, val, _tag in variants:
            got = C.auth_dll_subs(_rec(auth_dll_load=val))
            assert got == [sub], (val, got)
    # A DLL at an auth hook point that is not in the frozen set is not
    # a finding, even without a ticket.
    assert C.auth_dll_subs(_rec(
        auth_dll_load="Lsa:Notification Packages:random.dll")) == []


def test_auth_dll_twins_do_not_fire():
    for sub, twins in C.COV_AUTH_TWINS.items():
        for _tid, val in twins:
            assert C.auth_dll_subs(_rec(
                auth_dll_load=val, approved_tool=True,
                change_ticket=True)) == [], (sub, val)


def test_auth_dll_ticket_gate():
    # The evil name with a change ticket does not fire: a sanctioned
    # install of the same DLL is the documented benign confuser.
    assert C.auth_dll_subs(_rec(
        auth_dll_load="Lsa:Notification Packages:evilfilter.dll",
        approved_tool=True)) == []


def test_parent_spoof_every_variant_fires_and_twins_do_not():
    for sub, variants in C.COV_SPOOF_VARIANTS.items():
        for _vid, proc, parent, _tag in variants:
            assert C.parent_spoof_subs(
                _rec(process=proc, parent_process=parent)) == [sub]
    for sub, twins in C.COV_SPOOF_TWINS.items():
        for _tid, proc, parent in twins:
            assert C.parent_spoof_subs(
                _rec(process=proc, parent_process=parent)) == [], (sub, proc)


def test_tcc_fires_without_ticket_and_not_with_one():
    assert C.tcc_subs(_rec(tcc_modify=True)) == ["T1548.006"]
    assert C.tcc_subs(_rec(tcc_modify=True, approved_tool=True)) == []
    assert C.tcc_subs(_rec(tcc_modify=False)) == []
    for _tid, proc in C.COV_TCC_TWINS["T1548.006"]:
        assert C.tcc_subs(_rec(tcc_modify=True, approved_tool=True,
                               process=proc)) == []


def test_ssh_keys_fires_without_ticket_and_not_with_one():
    assert C.ssh_keys_subs(_rec(authorized_keys_write=1)) == ["T1098.004"]
    assert C.ssh_keys_subs(_rec(authorized_keys_write=3)) == ["T1098.004"]
    assert C.ssh_keys_subs(
        _rec(authorized_keys_write=1, approved_tool=True)) == []
    assert C.ssh_keys_subs(_rec(authorized_keys_write=0)) == []


def test_webshell_needs_all_three_legs():
    assert C.webshell_subs(_rec(process="w3wp.exe", powershell=70,
                                file_mods=2500)) == ["T1505.003"]
    # Each leg missing in turn: no fire.
    assert C.webshell_subs(_rec(process="w3wp.exe", powershell=70,
                                file_mods=80)) == []
    assert C.webshell_subs(_rec(process="w3wp.exe", powershell=10,
                                file_mods=2500)) == []
    assert C.webshell_subs(_rec(process="notepad.exe", powershell=70,
                                file_mods=2500)) == []
    # Benign maxima are below both thresholds (measured: 30 and 211
    # in the cov depth world, planted twins excluded).
    assert C.webshell_subs(_rec(process="w3wp.exe", powershell=30,
                                file_mods=211)) == []


def test_webshell_twins_do_not_fire():
    # Deploy day: file spike, no shell.
    assert C.webshell_subs(_rec(process="w3wp.exe", powershell=12,
                                file_mods=2500)) == []
    # Shell-shaped day: powershell high, no file spike.
    assert C.webshell_subs(_rec(process="nginx.exe", powershell=70,
                                file_mods=80)) == []


def test_variant_and_twin_counts_cover_every_sub():
    assert len(C.variant_rows()) == 16
    assert len(C.twin_rows()) == 10
    for sub in C.COV_SUBS:
        assert sum(1 for v in C.variant_rows() if v[0] == sub) >= 2, sub
        assert sum(1 for t in C.twin_rows() if t[0] == sub) >= 1, sub


def test_cov_subs_not_revoked():
    from umbra_val.attack_ids import assert_no_revoked, is_live
    assert_no_revoked(list(C.COV_SUBS), "cov1517")
    for sub in C.COV_SUBS:
        assert is_live(sub.split(".")[0]), sub


def test_coverage_counts_cov_pairs_under_their_tactics():
    base = coverage_pairs((), ())
    plus = coverage_pairs((), (), tuple(C.COV_SUBS))
    # 7 subs, plus the extra Stealth pair for T1134.004.
    assert plus["pairs"] == base["pairs"] + 8
    assert plus["per_tactic"]["Persistence"] == (
        base["per_tactic"]["Persistence"] + 5)
    assert plus["per_tactic"]["Privilege Escalation"] == (
        base["per_tactic"]["Privilege Escalation"] + 2)
    assert plus["per_tactic"]["Stealth"] == (
        base["per_tactic"]["Stealth"] + 1)
    # The extra Stealth pair needs the cov claim; without it, no pair.
    assert coverage_pairs((), (), ("T1134.004",))["per_tactic"]["Stealth"] == (
        base["per_tactic"]["Stealth"] + 1)


def test_t1556_002_keeps_both_tactic_pairs():
    # T1556.002 is claimed under Impair Defenses (v10 depth) AND
    # Persistence (v11 cov). The v10 claim alone earns only the Impair
    # pair; the cov claim adds the Persistence pair without removing it.
    base = coverage_pairs((), ())
    impair_only = coverage_pairs((), ("T1556.002",))
    assert impair_only["per_tactic"]["Impair Defenses"] == (
        base["per_tactic"]["Impair Defenses"] + 1)
    assert impair_only["per_tactic"]["Persistence"] == (
        base["per_tactic"]["Persistence"])
    both = coverage_pairs((), ("T1556.002",), ("T1556.002",))
    assert both["pairs"] == impair_only["pairs"] + 1
    assert both["per_tactic"]["Impair Defenses"] == (
        impair_only["per_tactic"]["Impair Defenses"])
    assert both["per_tactic"]["Persistence"] == (
        base["per_tactic"]["Persistence"] + 1)


def test_cov_detector_of_covers_every_sub():
    for sub in C.COV_SUBS:
        assert C.COV_DETECTOR_OF[sub] in DETECTORS, sub

"""v10 (Claude, Day 4 3 PM continuation) tests: the lsass tool rule and
its non-vacuous twin, the Impair Defenses depth pack with planted twins,
the C3-aware scorecard tactic map, and the source capability map.
Invariants, not tuned numbers."""

from __future__ import annotations

from types import SimpleNamespace

from umbra_val import impair as I
from umbra_val import lsass_tool as L
from umbra_val.attack_ids import REVOKED_BY
from umbra_val.config import DEFAULT
from umbra_val.detectors import CHANNEL, DETECTOR_ROOT_EVIDENCE, DETECTORS
from umbra_val.exec_cred import cred_subs, exec_subs
from umbra_val.risk import RULE_ANCHOR_QUALIFYING, RULE_ANCHOR_TWIN_VERDICTS
from umbra_val.scorecard import coverage_pairs
from umbra_val.source_map import FIELD_MAP, SCENARIOS, capability


def _rec(cmdline, lsass=False):
    return SimpleNamespace(cmdline=cmdline, lsass_access=lsass,
                           process=cmdline.split()[0] if cmdline else "")


def test_version():
    # v11 (Day 4 PM): version bumped validation-v10.0.0 ->
    # validation-v11.0.0 (P-COV ranks 15-17 + P-C3 wiring); rewritten to
    # the measured state, not deleted.
    assert DEFAULT.version == "validation-v13.0.0"  # v13 (Day 5 AM)


def test_lsass_tool_fires_on_the_attack_form_and_not_on_the_twin():
    atk = _rec("rundll32.exe comsvcs.dll MiniDump 672 lsass.dmp full", True)
    twin = _rec(L.BENIGN_PROCDUMP_CMDLINE, True)
    assert L.lsass_tool_hit(atk)
    assert not L.lsass_tool_hit(twin)
    assert L.PROCDUMP_LSASS.search(twin.cmdline)  # the twin IS procdump


def test_lsass_tool_needs_lsass_access():
    assert not L.lsass_tool_hit(_rec("rundll32.exe comsvcs.dll MiniDump 1 x full", False))


def test_lsass_evasion_table_is_as_documented():
    t = L.evasion_table()
    assert t["all_as_expected"]
    assert "procdump_attacker" in t["evades"]  # the known residual


def test_lsass_tool_anchors_and_lsass_access_still_does_not():
    assert "rule_lsass_tool" in RULE_ANCHOR_QUALIFYING
    assert "rule_lsass_access" not in RULE_ANCHOR_QUALIFYING
    assert "rule_impair_defense" not in RULE_ANCHOR_QUALIFYING
    assert RULE_ANCHOR_TWIN_VERDICTS["rule_lsass_tool"][0] is True


def test_new_detectors_registered_with_evidence_and_channel():
    for d in ("rule_lsass_tool", "rule_impair_defense"):
        assert DETECTORS[d][0] == "RULE"
        assert d in CHANNEL and DETECTOR_ROOT_EVIDENCE[d]
    assert CHANNEL["rule_impair_defense"] == "exec"
    assert "lsass_access" in DETECTOR_ROOT_EVIDENCE["rule_lsass_tool"]


def test_impair_every_variant_matches_only_its_own_sub():
    for sub, vid, cmd, _tag in I.variant_rows():
        assert I.impair_subs(_rec(cmd)) == [sub], (sub, vid)


def test_impair_three_variants_per_sub_minimum():
    for sub, vs in I.IMPAIR_VARIANTS.items():
        assert len(vs) >= 3, sub
        assert len({v[0] for v in vs}) == len(vs)


def test_impair_planted_twins_never_fire_and_cover_every_sub():
    assert set(I.IMPAIR_TWINS) == set(I.IMPAIR_VARIANTS)
    for sub, _i, cmd in I.twin_rows():
        assert I.impair_subs(_rec(cmd)) == [], (sub, cmd)


def test_impair_variants_do_not_cross_fire_v9_rules():
    for sub, vid, cmd, _tag in I.variant_rows():
        r = _rec(cmd)
        assert exec_subs(r) == [] and cred_subs(r) == [], (sub, vid)


def test_impair_subs_not_revoked_and_t1685_reached_from_revoked_map():
    revoked = set(REVOKED_BY)
    for sub in I.IMPAIR_SUBS:
        assert sub not in revoked
    targets = set(REVOKED_BY.values())
    for sub in I.IMPAIR_SUBS:
        if sub.startswith(("T1685", "T1686")):
            assert sub in targets, sub


def test_impair_caret_normalisation():
    assert I.impair_subs(_rec("wevtutil.exe s^l Secu^rity /e:fa^lse")) == ["T1685.001"]


def test_impair_shape_argv0_equals_process_and_ablation_arm():
    for bundle in (True, False):
        rec = SimpleNamespace(known_bad=False, attack_type="", process="x",
                              cmdline="", discovery_queries=0, categories=[],
                              powershell=0, new_api=False, api_name="")
        I._shape(rec, "auditctl -e 0", "T1685.004", "auditctl_disable", bundle=bundle)
        assert rec.process == "auditctl" and rec.known_bad
        assert rec.discovery_queries == (45 if bundle else 0)


def test_coverage_counts_impair_pairs_under_their_tactic():
    base = coverage_pairs((), ())
    plus = coverage_pairs((), ("T1685.004", "T1222.002"))
    assert plus["pairs"] == base["pairs"] + 2
    assert plus["per_tactic"]["Impair Defenses"] == base["per_tactic"]["Impair Defenses"] + 2


def test_source_map_covers_every_detector_field():
    for d, fields in DETECTOR_ROOT_EVIDENCE.items():
        for f in fields:
            assert f in FIELD_MAP, (d, f)


def test_source_capability_monotone_and_explicit_gaps():
    small = capability(SCENARIOS["network_only"])
    full = capability(SCENARIOS["full_stack"])
    assert full["detectors_runnable"] == full["detectors_total"]
    assert small["detectors_runnable"] < full["detectors_runnable"]
    for d, v in small["per_detector"].items():
        assert v["runnable"] == (not v["missing"])
    # without the command line, cmdline rules are gaps, never silent
    nocmd = capability(["windows_security"])
    assert not nocmd["per_detector"]["rule_impair_defense"]["runnable"]
    assert "cmdline" in nocmd["per_detector"]["rule_impair_defense"]["missing"]

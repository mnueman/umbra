"""WS-P34 (Umbra Day 4, validation v8): P4 quarantine coverage + u123
churn and P3 canary quarantine on the main path.

Every number pinned here was measured on the scored world (seed
20261130) in the WS-P34 runs; see SUMMARY.md. The blind runs are built
once per module (module-scoped fixture) because a champion + blind
challenger pair costs ~30 s.
"""
import pytest

from umbra_val.config import (ADJACENCY_GRID_HASH, DEFAULT,
                              NEAR_MISS_GRID_HASH, RANGE_GRID_HASH,
                              RANGE_TUNED)
from umbra_val.detectors import DetectorBank
from umbra_val.generate import generate
from umbra_val.quarantine import (REASON_NEAR_MISS, REASON_SUB_BAR,
                                  build_quarantine,
                                  required_quarantine_set)
from umbra_val.validate import (_blind_records, retrain_runs_blind,
                                score_all)

LEAKED = ["u005:37", "u019:33", "u050:37", "u073:39", "u156:36", "u170:38"]


@pytest.fixture(scope="module")
def world():
    _entities, records, registries = generate(DEFAULT)
    runs = retrain_runs_blind(records, registries, DEFAULT, warm_start=True)
    return {"records": records, "registries": registries, "runs": runs}


def test_near_miss_suspect_covers_five_leaked_days(world):
    """P4(a) diagnosis: 5 of the 6 leaked attack days sit in the
    champion's near-miss ledger (risk >= bar, exactly 2 channels).
    The suspect source must quarantine them plus contamination.
    Merged-tree state (anchor ON): u156:36 is no longer a near-miss,
    it is a champion case, because the P1 RULE anchor surfaces it
    (privesc, RULE hit at pct 1.0), so it is quarantined via
    open_case instead. The other four stay near-miss."""
    runs = world["runs"]
    q = runs["quarantine"]
    for key in ["u005:37", "u019:33", "u073:39", "u170:38"]:
        u, d = key.split(":")
        assert (u, int(d)) in q, key
        assert REASON_NEAR_MISS in q.reason_codes(u, int(d)), key
    assert ("u156", 36) in q
    assert q.reason_codes("u156", 36) == ["open_case"]


def test_sub_bar_suspect_catches_u050_37(world):
    """P4(a) diagnosis: u050:37 scores 32.45, below the 35.0 surface
    bar, so it is not a near-miss by the frozen predicate. The sub-bar
    source (risk >= t_critical 25.0, exactly 2 channels, >= 2
    families) must catch it."""
    runs = world["runs"]
    q = runs["quarantine"]
    assert ("u050", 37) in q
    assert REASON_SUB_BAR in q.reason_codes("u050", 37)


def test_quarantine_coverage_zero_missing_with_suspect_source(world):
    """P4(a): with the suspect source, the blind quarantine covers the
    full required set (0 missing, 0 leaked). Required is 734 in the
    merged tree (the P3+anchor champion has 257 open cases vs 252 in
    the anchor-OFF P34 run and 243 in v7); it was 730 anchor-OFF and
    729 in v7."""
    records, runs = world["records"], world["runs"]
    champ = runs["champion"]
    req = required_quarantine_set(records, 10, 40, champ["cases"])
    q = runs["quarantine"]
    # v10 (Claude): 741, measured. The v10 champion surfaces 258 cases
    # (new lsass-tool and impair RULE findings), so the required set
    # grows by 7; still 0 missing and 0 leaked.
    assert len(req) == 741
    assert req - q.keys() == set()
    assert len(runs["undetected_attack_days_in_training"]) == 0


def test_suspect_source_is_label_blind(world):
    """P4(a): the near-miss / sub-bar entries must not depend on
    ground-truth labels. Building from blind records and from labelled
    records with the same champion run must give the same suspect
    entries (the confirmed_bad source legitimately differs)."""
    records, runs = world["records"], world["runs"]
    champ = runs["champion"]
    blind = _blind_records(records, 40)

    def _suspect(q):
        return {k for k, rs in q.entries.items()
                if rs & {REASON_NEAR_MISS, REASON_SUB_BAR}}
    q_blind = build_quarantine(blind, DEFAULT, 10, 40,
                               champion_cases=champ["cases"],
                               baselines=champ["baselines"],
                               champion_run=champ)
    q_lab = build_quarantine(records, DEFAULT, 10, 40,
                             champion_cases=champ["cases"],
                             baselines=champ["baselines"],
                             champion_run=champ)
    assert _suspect(q_blind) == _suspect(q_lab)
    assert len(_suspect(q_blind)) > 0


def test_slew_cap_bounds_seasonal_movement(world):
    """P4(b): one refit moves a seasonal median or MAD by at most 25%
    from the prior value for the same (entity, feature, bucket). The
    challenger refits against the champion as prior; the cap is the
    refresh_median guard the module docstring promises."""
    runs = world["runs"]
    champ_b = runs["champion"]["baselines"]
    chall_b = runs["challenger"]["baselines"]
    checked = capped = 0
    for key, buckets in chall_b.seasonal.items():
        for how, (med, mad) in buckets.items():
            prev = champ_b.seasonal.get(key, {}).get(how)
            if prev is None:
                continue
            checked += 1
            assert prev[0] * 0.75 - 1e-9 <= med <= prev[0] * 1.25 + 1e-9, \
                (key, how, prev, (med, mad))
            assert prev[1] * 0.75 - 1e-9 <= mad <= prev[1] * 1.25 + 1e-9, \
                (key, how, prev, (med, mad))
            if (abs(med - prev[0] * 1.25) < 1e-9
                    or abs(med - prev[0] * 0.75) < 1e-9
                    or abs(mad - prev[1] * 1.25) < 1e-9
                    or abs(mad - prev[1] * 0.75) < 1e-9):
                capped += 1
    assert checked > 1000, checked
    assert capped > 0, "slew cap never engaged"


def test_u123_baseline_protected_under_p3(world):
    """P4(b) + P3 interaction, measured: under P3 the champion scores
    u123's benign days 32-39 as sub-bar suspect days, so they are
    quarantined and u123 is warm-started (broad scope): the challenger
    keeps the champion baseline exactly, (2.0, 1.4826), instead of
    absorbing the higher benign days 30-39. Pre-P3 the slew cap alone
    held it at (2.5, 1.8533) and the day stayed lost; with the
    quarantine + warm-start copy, u123:55 surfaces as a case with the
    discovery channel back. The cap test above still pins the cap
    itself; this test pins the interaction that actually recovers
    the day."""
    runs = world["runs"]
    q = runs["quarantine"]
    assert sorted(d for (u, d) in q.keys() if u == "u123") == \
        [32, 33, 34, 35, 36, 37, 38, 39]
    assert all(REASON_SUB_BAR in q.reason_codes("u123", d)
               for d in range(32, 40))
    assert "u123" in runs["challenger"]["baselines"].warm_started
    med, mad = runs["challenger"]["baselines"].seasonal[
        ("u123", "discovery_queries")][1]
    assert med == pytest.approx(2.0, abs=1e-9)
    assert mad == pytest.approx(1.4826, abs=1e-4)
    cases = [(c.risk, sorted(c.channels)) for c in runs["challenger"]["cases"]
             if c.user_id == "u123" and c.day == 55]
    assert len(cases) == 1 and "discovery" in cases[0][1], cases


def test_u123_recovers_without_warm_start_too():
    """Same recovery with warm-start OFF (the D1-decided default):
    the quarantined days 32-39 leave the challenger's seasonal fit
    entirely, so bucket 1 fits on days 10-29 only: median 2.0, MAD
    1.11195, vol_discovery raw 6.2952 at pct 0.9991, and u123:55
    surfaces with 4 channels. The recovery does not depend on
    warm-start."""
    from umbra_val.detectors import _calibrate
    _entities, records, registries = generate(DEFAULT)
    rec55 = {(r.user_id, r.day): r for r in records}[("u123", 55)]
    runs = retrain_runs_blind(records, registries, DEFAULT, warm_start=False)
    chall = runs["challenger"]
    med, mad = chall["baselines"].seasonal[("u123", "discovery_queries")][1]
    assert med == pytest.approx(2.0, abs=1e-9)
    assert mad == pytest.approx(1.11195, abs=1e-4)
    raw = chall["bank"]._raw_scores(rec55, multi_raw=0.0)["vol_discovery"]
    assert raw == pytest.approx(6.2952, abs=1e-3)
    assert _calibrate(chall["bank"].ref["vol_discovery"], raw) >= 0.99
    cases = [c for c in chall["cases"]
             if c.user_id == "u123" and c.day == 55]
    assert len(cases) == 1 and len(cases[0].channels) == 4


def test_p3_bank_honours_auto_quarantine(world):
    """P3: the DetectorBank fit honours the AUTO canary quarantine on
    the main scored path. The champion run's bank must carry exactly
    the AUTO quarantine keys, and its calibration reference must
    differ from a no-quarantine fit."""
    records, registries = world["records"], world["registries"]
    champ = world["runs"]["champion"]
    q = champ["quarantine"]
    bank = champ["bank"]
    assert bank._qkeys == q.keys()
    assert len(bank._qkeys) > 0
    run_noq = score_all(records, registries, DEFAULT,
                        train_days=30, train_start=0, quarantine=None)
    bank_noq = run_noq["bank"]
    assert bank_noq._qkeys == set()
    differs = []
    for d in bank.ref:
        a, b = bank.ref[d], bank_noq.ref[d]
        if len(a) != len(b) or not (a == b).all():
            differs.append(d)
    assert differs, "quarantine honouring changed no calibration reference"


def test_p3_freeze_values_unchanged_and_hashes_pinned():
    """P3 re-freeze replay (recorded run): the full gate grid was
    re-run with quarantine honouring (run_tune_p3.py, 48 configs).
    The frozen values still win, so RANGE_TUNED is unchanged; the
    grid hashes are the merged-tree P3-measured values (anchor ON +
    P3; the anchor-OFF P34 scratch hashes b567518f / dd87a7e6 /
    41fea46a are reference points only). This pins the hashes so
    an edit without a re-run fails loudly. The live re-run itself is
    recorded in tune_merged_p3.json / tune_merged_nm_adj.json."""
    # v10 (Claude): hashes re-frozen after a live re-run with the two
    # new RULE detectors; frozen values still win all three grids.
    # v14 (PREREG-v14-ADDENDUM-2 P-REFREEZE-2): re-pinned after live
    # re-runs on 5 runs (Windows / Python 3.12 and Linux / Python 3.13);
    # the v13 multiday layer moved all three grids' measured outputs and
    # the frozen values still win. v13 pins: b76b463e / 2b04babb / 2962b475.
    assert RANGE_TUNED == {"t_surface": 35.0, "min_channels": 3,
                           "channel_min_pct": 0.99, "t_critical": 25.0}
    assert RANGE_GRID_HASH == \
        "b5a79bb5c838845b17c72968fec6302903f5a7114535bd0975b058dfb90a3015"   # PREREG-REAL-2-REFREEZE
    assert NEAR_MISS_GRID_HASH == \
        "0893dffd16253075e25540d64a02e63ba656fb05a55b797047b8b67618c02445"
    assert ADJACENCY_GRID_HASH == \
        "9f1e92ce9ae0755c6ea3cc9d272b1b88f2d51cdadfd9947de937ed812c5aa56e"

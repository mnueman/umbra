"""P-MULTIDAY tests (Day 5 AM, prereg-v13).

The layer is measured on the range world; these tests guard the
guarantees, not the tuned numbers: determinism (replay byte-identical),
the fired-window registry (no re-fire within W days), the ancestry
rule (a multi-day finding shares its channel with the daily volume
finding), the gap reset, the ticket gate, and OFF by default.
Twin shapes live in measure_multiday.py (the harness); the tests
assert the twin table on the range world at the shipped triple.
"""

import json
import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from umbra_val.config import DEFAULT
from umbra_val.detectors import CHANNEL, DETECTOR_ROOT_EVIDENCE
from umbra_val.generate import generate
from umbra_val.multiday import compute_multiday
from measure_multiday import (build_twins, run_twins)
from measure_multiday import test_days as _twin_test_days
from measure_multiday import train_days as _twin_train_days

SHIPPED = dict(multiday_exfil_mult=20.0, multiday_scan_mult=5.0,
               multiday_clone_mult=10.0)


def _cfg(**over):
    kw = dict(multiday_enabled=True)
    kw.update(SHIPPED)
    kw.update(over)
    return replace(DEFAULT, **kw)


def test_multiday_replay_byte_identical():
    """Determinism: two runs over the same records produce a
    byte-identical findings list."""
    _, records, _ = generate(replace(DEFAULT, seed=20261131))
    cfg = _cfg()
    a = compute_multiday(records, cfg)
    b = compute_multiday(records, cfg)
    sa = json.dumps(a, sort_keys=True, separators=(",", ":"))
    sb = json.dumps(b, sort_keys=True, separators=(",", ":"))
    assert sa == sb, "multiday replay diverged"
    assert len(a) > 0, "expected multiday findings on the range world"


def test_multiday_twins_range_shipped_triple():
    twins = run_twins(20261131, _cfg(seed=20261131))
    for name, (fired, ok) in twins.items():
        assert ok, f"twin {name} failed at shipped triple: fired {fired}"


def test_multiday_no_refire_within_window():
    """Fired-window registry: the slow-exfil twin fires once (day 34)
    and never re-fires while the window still contains the firing day."""
    _, records, _ = generate(replace(DEFAULT, seed=20261131))
    twins = build_twins()
    all_recs = records + [r for rs in twins.values() for r in rs]
    fs = [f for f in compute_multiday(all_recs, _cfg(seed=20261131))
          if f["user_id"] == "u901"
          and f["detector_id"] == "multiday_exfil"]
    assert [f["day"] for f in fs] == [34], fs


def test_multiday_ancestry_shares_daily_channel():
    """Ancestry rule: each multi-day detector shares its channel (and
    root evidence field) with the daily volume detector on the same
    evidence, so it can never be a second channel."""
    assert CHANNEL["multiday_exfil"] == CHANNEL["vol_egress"] == "egress_vol"
    assert CHANNEL["multiday_scan"] == CHANNEL["vol_discovery"] == "discovery"
    assert CHANNEL["multiday_clone"] == CHANNEL["vol_file_reads"] == "files"
    assert DETECTOR_ROOT_EVIDENCE["multiday_exfil"] == frozenset({"egress_mb"})
    assert DETECTOR_ROOT_EVIDENCE["multiday_scan"] == frozenset(
        {"discovery_queries"})
    assert DETECTOR_ROOT_EVIDENCE["multiday_clone"] == frozenset({"file_reads"})


def test_multiday_gap_reset():
    """A gap longer than 3 days resets the window: 3 days of 40 MB to
    a rare dest, a 4-day gap, then 2 more days (200 MB total across the
    gap) must NOT fire, because no 5-day window holds the whole shape."""
    recs = _twin_train_days("u930", egress_dest="10.0.1.1")
    recs += _twin_test_days("u930", range(30, 33), egress_mb=40.0,
                           egress_dest="203.0.113.99", distinct_egress_dests=1)
    recs += _twin_test_days("u930", range(37, 39), egress_mb=40.0,
                           egress_dest="203.0.113.99", distinct_egress_dests=1)
    recs += _twin_test_days("u930", range(39, 40))
    fs = [f for f in compute_multiday(recs, _cfg())
          if f["user_id"] == "u930"]
    assert fs == [], fs


def test_multiday_on_by_default_shipped_triple():
    # Day 5 AM P-MULTIDAY (SHIPPED): the coordinator enables the layer
    # in the v13 default config at the shipped triple 20/5/10 (see
    # RESULTS-MULTIDAY.md). The workstream measured with the flag off by
    # default in its scratch tree; the shipped default is ON. The OFF
    # path is gated in validate.score_all / DetectorSet.multiday_findings
    # and was measured by the workstream: with the flag off, the scored
    # world reproduces v12 exactly (258 cases, 8.6/day, precision 0.601,
    # recall_entity 0.855).
    assert DEFAULT.multiday_enabled is True
    assert DEFAULT.multiday_exfil_mult == 20.0
    assert DEFAULT.multiday_scan_mult == 5.0
    assert DEFAULT.multiday_clone_mult == 10.0


def test_multiday_scanner_ticket_gate():
    """The ticketed scanner twin is silent even though its volume is
    12x the scan floor; the gate, not the bar, excludes it."""
    _, records, _ = generate(replace(DEFAULT, seed=20261131))
    twins = build_twins()
    all_recs = records + [r for rs in twins.values() for r in rs]
    fs = [f for f in compute_multiday(all_recs, _cfg(seed=20261131))
          if f["user_id"] == "u907"
          and f["detector_id"] == "multiday_scan"]
    assert fs == [], fs

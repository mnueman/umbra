"""v7 (Claude, Day 3 reply 2): coverage pair math, label-blind retrain
input and the window-aware lost-entity check."""
from umbra_val import perimeter as P
from umbra_val.config import DEFAULT
from umbra_val.generate import generate
from umbra_val.scorecard import coverage_pairs, score_coverage
from umbra_val.validate import _blind_records


def test_pair_math_with_perimeter_claims():
    # Day 4 P2 (span S=3 frozen): claimed perimeter subs stay 32, so
    # pairs stay 187 and coverage 65.1. (At S=1 this would read 31/186/
    # 65.0; see ws-p2/SUMMARY.md.)
    # v11 P-C3 (Day 4 PM): the C3 re-measure removes 17 endpoint pairs
    # (155 -> 138), so with the same 32 perimeter claims pairs read 170
    # and coverage 63.8. Rewritten to the measured state, not deleted.
    # v13 P-R7B (Day 5 AM): the anchor claims the three previously
    # unclaimed subs (T1585.002, T1586.002, T1587.003), so perimeter
    # claims read 35, pairs read 173 and coverage 64.0.
    claimed = P.coverage(P.run_world(DEFAULT.seed)["backtest"])["claimed"]
    cp = coverage_pairs(claimed)
    assert cp["pair_total"] == 618
    assert cp["endpoint_pairs"] == 138 and cp["perimeter_pairs"] == 35
    assert cp["pairs"] == 173 and len(cp["live"]) == 15
    score, math = score_coverage(claimed)
    assert score == 64.0, math


def test_label_blind_records_hide_every_label_before_day_40():
    _, records, _ = generate(DEFAULT)
    blind = _blind_records(records, 40)
    assert not any(r.known_bad for r in blind if r.day < 40)
    assert any(r.known_bad for r in records if r.day < 40)
    # labels from day 40 on are kept (they score the gate, never train it)
    assert [r.known_bad for r in blind if r.day >= 40] == \
           [r.known_bad for r in records if r.day >= 40]


def test_version_is_v8():
    # v8 (Day 4): version bumped from validation-v7.0.0; the test is
    # rewritten to the measured new state, not deleted. v9: bumped to
    # validation-v9.0.0 (Claude Day 4 reply), then v10.0.0 (continuation),
    # then v11.0.0 (Day 4 PM), v12.0.0 (Claude Day 5 3 AM), same treatment.
    assert DEFAULT.version == "validation-v13.0.0"  # v13 (Day 5 AM)

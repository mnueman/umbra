"""v11 P-C3: the scorecard Coverage category reads the C3 count.

The full C3 re-measure of all 218 v10 pairs (C3_RESULTS.json in this tree,
measured by hidden_files/day4-pm-work/scratch-c3/c3_measure.py on the v10
surfacing rule, R7 not shipped) found 17 endpoint pairs are NOT
C3-claimable. config.C3_NOT_CLAIMED_PAIRS freezes that set; coverage_pairs
subtracts it. These tests pin the wiring to the measurement record.
"""
import json
from pathlib import Path

from umbra_val.config import C3_NOT_CLAIMED_PAIRS
from umbra_val.scorecard import coverage_pairs, score_coverage

TREE = Path(__file__).resolve().parent.parent

# Frozen v10 claim lists, read from the verified v10 results.json record.
# They are measurement outputs, not code: the test reads them so the 201
# total is recomputed from the same inputs run.py uses.
V10_PERIMETER_CLAIMED = [
    "T1048.002", "T1071.004", "T1090.003", "T1102.002", "T1566.001",
    "T1566.002", "T1566.003", "T1567.002", "T1567.004", "T1568.002",
    "T1583.001", "T1583.006", "T1583.008", "T1584.001", "T1588.004",
    "T1589.002", "T1590.002", "T1590.004", "T1590.005", "T1592.002",
    "T1595.001", "T1595.002", "T1595.003", "T1598.001", "T1598.002",
    "T1598.003", "T1608.001", "T1608.002", "T1608.003", "T1608.004",
    "T1608.005", "T1608.006",
]
V10_DEPTH_CLAIMS = [
    "T1003.002", "T1003.003", "T1003.004", "T1003.005", "T1003.006",
    "T1003.007", "T1003.008", "T1059.002", "T1059.003", "T1059.004",
    "T1059.005", "T1059.006", "T1059.007", "T1059.008", "T1059.009",
    "T1059.010", "T1059.011", "T1059.012", "T1059.013",
    "T1222.001", "T1222.002", "T1553.004", "T1553.005", "T1556.002",
    "T1685.001", "T1685.002", "T1685.003", "T1685.004", "T1685.006",
    "T1686.001", "T1686.002",
]
# v11 P-COV ranks 15-17 claims (cov1517.measure, C3 rule).
V11_COV_CLAIMS = [
    "T1556.002", "T1556.003", "T1556.008", "T1134.004", "T1548.006",
    "T1098.004", "T1505.003",
]


def _c3_record():
    return json.loads((TREE / "C3_RESULTS.json").read_text())


def test_c3_lost_set_matches_measurement():
    rec = _c3_record()
    assert rec["pairs_before"] == 218
    assert rec["pairs_after"] == 201
    assert rec["endpoint_c3_count"] == 138
    lost = set()
    for key, v in rec["endpoint_per_pair"].items():
        tactic, sub = key.split(":", 1)
        if v.get("c3", 0) == 0:
            lost.add((tactic, sub))
    assert lost == set(C3_NOT_CLAIMED_PAIRS), (
        f"frozen set drifted from measurement: "
        f"extra={set(C3_NOT_CLAIMED_PAIRS) - lost} missing={lost - set(C3_NOT_CLAIMED_PAIRS)}")
    assert len(C3_NOT_CLAIMED_PAIRS) == 17


def test_coverage_pairs_c3_endpoint_only():
    cp = coverage_pairs()
    assert cp["endpoint_pairs"] == 138
    assert cp["pairs"] == 138
    assert cp["per_tactic"]["Discovery"] == 0
    assert cp["per_tactic"]["Collection"] == 0
    assert cp["per_tactic"]["Lateral Movement"] == 0


def test_coverage_pairs_c3_total_201():
    cp = coverage_pairs(V10_PERIMETER_CLAIMED, V10_DEPTH_CLAIMS)
    assert cp["pairs"] == 201
    assert cp["endpoint_pairs"] == 138
    assert cp["perimeter_pairs"] == 32
    assert cp["depth_pairs"] == 31
    assert sorted(cp["live"]) and len(cp["live"]) == 15


def test_coverage_score_c3_is_66_3():
    s, _m = score_coverage(V10_PERIMETER_CLAIMED, V10_DEPTH_CLAIMS)
    assert s == 66.3


def test_coverage_pairs_c3_plus_cov_209():
    cp = coverage_pairs(V10_PERIMETER_CLAIMED, V10_DEPTH_CLAIMS, V11_COV_CLAIMS)
    assert cp["pairs"] == 209
    assert cp["depth_pairs"] == 39
    s, _m = score_coverage(V10_PERIMETER_CLAIMED, V10_DEPTH_CLAIMS, V11_COV_CLAIMS)
    assert s == 66.9

"""W-R7B holdout read: perimeter RULE anchor positive restriction (P-R7B).

Reads holdout seeds 20261201-03 ONCE, after prereg-v13.md was hash-pinned
(sha256 9c4274723b1e407246cff43dc9443d810d89475f1abe83cb5a5294cc8dc510be).
One generated world and one scored finding set per seed, shared across the
OFF and ON arms, frozen gate (S=3 span, C1 CT lead 6 days via the
build_cases defaults). ON uses the explicit positive-restriction gate
(rule_anchor + anchor_channels = PERIMETER_ANCHOR_CHANNELS); OFF is the
frozen gate. No EXCL arm: the range re-measurement already showed ON and
EXCL byte-identical on 20261132, and the prereg criteria do not use EXCL.

Holdout floors (prereg-v13.md P-R7B): recall_campaign >= 0.75,
precision_day >= 0.70, scanner_FP(ON) <= scanner_FP(OFF) + 2, on EACH
holdout. The anchor-only audit is reported per holdout as supporting
evidence (the 25 percent scanner-share cap is a range criterion).

Usage: python tools/r7b_holdouts.py
Writes: R7B-holdouts.json
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from umbra_val.config import PERIMETER_ANCHOR_CHANNELS
from umbra_val.perimeter import (DETECTORS, PERIM_GATE, backtest,
                                 build_cases, generate_perimeter,
                                 scanner_fps, score_findings)

HOLDOUT_SEEDS = (20261201, 20261202, 20261203)

_DET = {d["id"]: d for d in DETECTORS}


def _metrics(world, cases):
    bt = backtest(world, cases)
    return {
        "cases": bt["cases"],
        "cases_per_day": bt["cases_per_day"],
        "precision_day": bt["precision_day"],
        "recall_campaign": bt["recall_campaign"],
        "recall_campaign_non_lone": bt["recall_campaign_non_lone"],
        "false_benign": bt["false_benign"],
        "known_bad_cases": bt["known_bad_cases"],
        "scanner_fp": len(scanner_fps(world, cases)),
        "dropped_by_budget": bt["dropped_by_budget"],
        "queued_cases": bt["queued_cases"],
    }


def _is_tp(world, case):
    bad_days = {(r.key, r.day) for r in world["records"]
                if r.known_bad and r.day >= 30}
    return any((case["key"], f[3]) in bad_days for f in case["findings"])


def _audit(world, on_cases, off_cases, scanner_on):
    off_keys = {(c["key"], c["day"]) for c in off_cases}
    scanner_keys = {(c["key"], c["day"]) for c in scanner_on}
    recs = {(r.key, r.day): r for r in world["records"]}
    rows = []
    for c in on_cases:
        if (c["key"], c["day"]) in off_keys:
            continue
        tp = _is_tp(world, c)
        anchors = sorted({f[0] for f in c["findings"]
                          if _DET.get(f[0], {}).get("family") == "RULE"
                          and f[2] >= 0.999
                          and _DET.get(f[0], {}).get("channel")
                          in PERIMETER_ANCHOR_CHANNELS})
        rec = recs[(c["key"], c["day"])]
        if tp:
            kind = "TP"
        elif (c["key"], c["day"]) in scanner_keys:
            kind = "FP-scanner"
        else:
            kind = "FP-other"
        rows.append({
            "key": c["key"], "day": c["day"], "served_day": c["served_day"],
            "risk": c["risk"], "channels": c["channels"],
            "kind": kind, "anchor_detectors": anchors,
            "benign_tag": rec.benign_tag or "",
            "truth": rec.campaign if rec.known_bad else "",
        })
    return rows


def main():
    per_seed = {}
    all_pass = True
    for seed in HOLDOUT_SEEDS:
        world = generate_perimeter(seed)
        findings = score_findings(world)
        off = build_cases(world, findings, dict(PERIM_GATE))
        on = build_cases(world, findings,
                         dict(PERIM_GATE, rule_anchor=True,
                              anchor_channels=PERIMETER_ANCHOR_CHANNELS))
        # Determinism: rebuild ON, identical case set.
        on2 = build_cases(world, findings,
                          dict(PERIM_GATE, rule_anchor=True,
                               anchor_channels=PERIMETER_ANCHOR_CHANNELS))
        det = {(c["key"], c["day"]) for c in on} == \
            {(c["key"], c["day"]) for c in on2}
        m_off = _metrics(world, off)
        m_on = _metrics(world, on)
        audit = _audit(world, on, off, scanner_fps(world, on))
        n_anchor = len(audit)
        n_scanner = sum(1 for r in audit if r["kind"] == "FP-scanner")
        n_tp = sum(1 for r in audit if r["kind"] == "TP")
        n_other = sum(1 for r in audit if r["kind"] == "FP-other")
        share = (n_scanner / n_anchor) if n_anchor else 0.0
        criteria = {
            "recall>=0.75": m_on["recall_campaign"] >= 0.75,
            "precision_day>=0.70": (m_on["precision_day"] or 0) >= 0.70,
            "scanner_fp_ON<=OFF+2":
                m_on["scanner_fp"] <= m_off["scanner_fp"] + 2,
        }
        passed = all(criteria.values())
        all_pass = all_pass and passed
        per_seed[str(seed)] = {
            "arms": {"OFF": m_off, "ON": m_on},
            "determinism_on_rebuild_identical": det,
            "anchor_only_summary": {
                "n_anchor_only": n_anchor, "tp": n_tp,
                "fp_scanner": n_scanner, "fp_other": n_other,
                "scanner_share_of_anchor_only": round(share, 4),
            },
            "anchor_only_audit": audit,
            "holdout_criteria": criteria,
            "holdout_pass": passed,
        }
        print(f"seed {seed}: OFF recall={m_off['recall_campaign']:.3f} "
              f"prec={m_off['precision_day']:.3f} scanFP={m_off['scanner_fp']} "
              f"cases={m_off['cases']} | ON recall={m_on['recall_campaign']:.3f} "
              f"nonlone={m_on['recall_campaign_non_lone']:.3f} "
              f"prec={m_on['precision_day']:.3f} cpd={m_on['cases_per_day']:.2f} "
              f"scanFP={m_on['scanner_fp']} fb={m_on['false_benign']} "
              f"cases={m_on['cases']} | anchor-only n={n_anchor} TP={n_tp} "
              f"FP-scanner={n_scanner} FP-other={n_other} share={share:.3f} "
              f"det={det} pass={passed}")
    result = {"holdout_seeds": list(HOLDOUT_SEEDS),
              "per_seed": per_seed,
              "all_holdout_floors_pass": all_pass}
    out = Path(__file__).resolve().parent.parent / "R7B-holdouts.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True))
    print(f"all holdout floors pass: {all_pass}")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()

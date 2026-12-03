"""WS-P2 (Day 4, prereg P2): perimeter co-occurrence span grid.

Thin driver over umbra_val.perimeter.tune_span: the grid table and its
hash are computed by the frozen function, so this script can never drift
from it. Adds the per-S background-scanner FP case detail (keys/days)
that the hashed rows omit, and prints the decision-rule check.

Usage: python tools/grid_span_p2.py [--seed 20261131] [--out FILE]
"""
from __future__ import annotations

import argparse
import json
import sys
import time

sys.path.insert(0, ".")

from umbra_val import perimeter as P  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261131)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    t0 = time.time()
    res = P.tune_span(args.seed)
    # Per-S scanner-FP detail (not part of the hashed rows).
    world = P.generate_perimeter(args.seed)
    findings = P.score_findings(world)
    detail = {}
    for span in (None, 1, 2, 3, 7):
        gate = dict(P.PERIM_GATE)
        gate["span_days"] = span
        cases = P.build_cases(world, findings, gate)
        detail[str(span)] = P.scanner_fps(world, cases)
    out = {"range_seed": args.seed, "perimeter_seed": args.seed + P.PERIM_SEED_OFFSET,
           "gate": dict(P.PERIM_GATE), "grid_hash": res["grid_hash"],
           "best": res["best"], "span7_equals_no_limit": res["span7_equals_no_limit"],
           "elapsed_seconds": round(time.time() - t0, 1),
           "rows": res["rows"], "scanner_fp_cases": detail}
    print(f"range seed {args.seed}  perimeter seed {args.seed + P.PERIM_SEED_OFFSET}  "
          f"grid_hash {res['grid_hash']}  best S={res['best']}  "
          f"S=7 reproduces no-limit exactly: {res['span7_equals_no_limit']}")
    print(f"{'span':>5} {'prec':>6} {'recall':>6} {'nonlone':>7} {'cases/d':>7} "
          f"{'cases':>5} {'FB':>2} {'FP':>3} {'scanFP':>6}")
    for r in res["rows"]:
        print(f"{str(r['span_days']):>5} {r['precision_day']:>6} {r['recall_campaign']:>6} "
              f"{r['recall_campaign_non_lone']:>7} {r['cases_per_day']:>7} {r['cases']:>5} "
              f"{r['false_benign']:>2} {r['fp_total']:>3} {r['scanner_fp']:>6}")
    base = next(r for r in res["rows"] if r["span_days"] is None)
    print("prereg P2 check (range world): maximise precision s.t. recall >= 0.60, "
          f"cases/day <= 8, FB == 0; tie-break smaller S; must beat baseline {base['precision_day']}.")
    if args.out:
        with open(args.out, "w") as fh:
            json.dump(out, fh, indent=2, sort_keys=True)
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

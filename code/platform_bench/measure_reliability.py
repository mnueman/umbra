"""PREREG-PLATFORM-P2 measurement. From code/:
    python -m platform_bench.measure_reliability <out.json> [seed ...]
Default: the three test seeds. Labels are read only after the run."""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

from umbra_platform.core import engine
from umbra_platform.packs.reliability.pack import assemble, pack
from platform_bench.reliability_world import CORROBORATED, SINGLE, TEST_SEEDS, generate


def measure(seed: int, drop_crash: bool = False) -> dict:
    rows, labels, twins = generate(seed)
    if drop_crash:                     # P2c criterion 6: the no-field (v0.1.2) path
        rows = [{k: v for k, v in r.items() if k != "crash_restarts"} for r in rows]
    pk = pack()
    r1 = engine.run(pk, assemble(rows))
    r2 = engine.run(pk, assemble(rows))
    cases, watch = r1["cases"], r1["watchlist"]
    # ---- labels from here on
    def hits(entries, lb, slack):
        return [c for c in entries if c["key"] == "svc:" + lb["service"] and lb["start"] <= c["day"] <= lb["end"] + slack]
    per_type = {t: [0, 0, 0, 0] for t in CORROBORATED + SINGLE}    # n, case, watch, cases_on_single
    for lb in labels:
        pt = per_type[lb["type"]]
        pt[0] += 1
        on_case = bool(hits(cases, lb, 1))
        on_watch = bool(hits(watch, lb, 1))
        pt[1] += on_case
        pt[2] += on_watch
    tp, fp_tags = 0, Counter()
    for c in cases:
        lab = [lb for lb in labels if c["key"] == "svc:" + lb["service"] and lb["start"] <= c["day"] <= lb["end"] + 2]
        if lab:
            tp += 1
        else:
            tags = twins.get((c["key"][4:], c["day"]), []) or ["none"]
            for t in tags:
                fp_tags[t] += 1
    corr_n = sum(per_type[t][0] for t in CORROBORATED)
    corr_hit = sum(per_type[t][1] for t in CORROBORATED)
    return {"seed": seed, "cases": len(cases), "watchlist": len(watch),
            "precision": round(tp / len(cases), 3) if cases else None,
            "corroborated_recall": round(corr_hit / corr_n, 3),
            "per_type_n_case_watch": {t: v[:3] for t, v in per_type.items()},
            "cases_on_single_family_types": sum(per_type[t][1] for t in SINGLE),
            "false_positive_twin_tags": dict(fp_tags),
            "deterministic": r1["cases"] == r2["cases"] and r1["watchlist"] == r2["watchlist"]}


def main(argv):
    drop = "--no-crash-field" in argv
    seeds = [int(s) for s in argv[2:] if not s.startswith("--")] or list(TEST_SEEDS)
    res = {"prereg": "PREREG-PLATFORM-P2.md / P2B / P2C", "no_crash_field": drop,
           "runs": [measure(s, drop) for s in seeds]}
    for r in res["runs"]:
        print(json.dumps(r), flush=True)
    Path(argv[1]).write_text(json.dumps(res, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main(sys.argv)

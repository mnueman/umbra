"""PREREG-PLATFORM-P4 measurement on the TEST seeds (run once, after the
pack was frozen in commit 0ec0d41). From code/:
    python -m platform_bench.measure_code <out.json>
"""
from __future__ import annotations

import json
import sys
from collections import Counter

from umbra_core import alerting
from umbra_platform.core import engine
from umbra_platform.packs.code.pack import PACK_VERSION, assemble, pack
from platform_bench.code_world import generate

TEST_SEEDS = (20261311, 20261312, 20261313)


def measure(seed: int) -> dict:
    g = generate(seed)
    w = assemble(g["changes"], g["base_date"], languages=g["languages"], sarif=g["sarif"])
    r1, r2 = engine.run(pack(), w), engine.run(pack(), assemble(g["changes"], g["base_date"],
                                                                languages=g["languages"], sarif=g["sarif"]))
    lab = g["labels"]
    cases = r1["cases"]

    def hits(lb):
        return [c for c in cases if c["key"] == "author:" + lb["author"] and lb["start"] <= c["day"] <= lb["end"] + 1]
    tp = [c for c in cases if any(c["key"] == "author:" + lb["author"] and lb["start"] <= c["day"] <= lb["end"] + 1
                                  for lb in lab)]
    twin_keys = {("author:" + a, d) for a, d, _t in g["twins"]}
    lab_keys = {("author:" + lb["author"], d) for lb in lab for d in (lb["start"], lb["end"] + 1)}
    twin_cases = [c for c in cases if (c["key"], c["day"]) in twin_keys and (c["key"], c["day"]) not in lab_keys]
    zig = [lb for lb in lab if lb["lang"] == "zig"]
    sarif_auth = {c["author"] for c in g["changes"] if c["id"] in g["sarif"]}
    sarif_cases = [c for c in cases if c["key"].split(":", 1)[1] in sarif_auth]
    # alert layer: incidents over the pack's cases (one global cap)
    from umbra_core.schemas import CaseV1, EntityRef, VerdictV1
    cv = [CaseV1(case_id=f"{c['key']}|{c['day']}", engine="code", entity=EntityRef("user", c["key"].split(":", 1)[1]),
                 day=c["day"], date="", risk=float(c["risk"]), families=tuple(c["families"]), agents=("Code review",),
                 channels=tuple(c["channels"]), techniques=tuple(c["subs"]), finding_ids=(), surfaced_via="corroborated",
                 verdict=VerdictV1(verdict="suspicious", confidence="medium", rubric=(), reason_code=None,
                                   injection_flag=False, residual_risk=float(c["risk"]), auto_clear="disabled"))
          for c in cases]
    s = alerting.alert_summary(alerting.build_incidents(cv, g["base_date"]))
    return {"seed": seed, "changes": len(g["changes"]), "incidents_labelled": len(lab), "cases": len(cases),
            "recall": round(sum(bool(hits(lb)) for lb in lab) / len(lab), 3),
            "recall_by_type": {t: f"{sum(bool(hits(lb)) for lb in lab if lb['type'] == t)}/{n}"
                               for t, n in sorted(Counter(lb["type"] for lb in lab).items())},
            "precision": round(len(tp) / len(cases), 3) if cases else None,
            "false_cases": [(c["key"], c["day"], c["families"]) for c in cases if c not in tp],
            "twin_cases": len(twin_cases), "twins_planted": len(g["twins"]),
            "zig_recall": f"{sum(bool(hits(lb)) for lb in zig)}/{len(zig)}",
            "sarif_changes": len(g["sarif"]),
            "sarif_corroborates": all("SCANNER" in c["families"] and len(c["families"]) >= 2 for c in sarif_cases
                                      if any(t[0] == "S_SARIF" for t in c["findings"])),
            "scanner_cases": sum(1 for c in cases if "SCANNER" in c["families"]),
            "alert_max_non_malicious_per_day": s["max_non_malicious_per_day"],
            "deterministic": r1["cases"] == r2["cases"] and r1["watchlist"] == r2["watchlist"]}


def main(argv):
    res = {"prereg": "PREREG-PLATFORM-P4.md", "pack_version": PACK_VERSION, "frozen_commit": "0ec0d41",
           "seeds": [measure(s) for s in TEST_SEEDS]}
    S = res["seeds"]
    lab = sum(s["incidents_labelled"] for s in S)
    rec = sum(s["recall"] * s["incidents_labelled"] for s in S) / lab
    cs = sum(s["cases"] for s in S)
    prec = sum((s["precision"] or 0) * s["cases"] for s in S) / max(1, cs)
    zn = [tuple(map(int, s["zig_recall"].split("/"))) for s in S]
    zr = sum(a for a, _b in zn) / max(1, sum(b for _a, b in zn))
    res["criteria"] = {
        "c1_recall_ge_0.90": round(rec, 3) >= 0.90, "recall": round(rec, 3),
        "c2_precision_ge_0.80_and_no_twin_cases": round(prec, 3) >= 0.80 and all(s["twin_cases"] == 0 for s in S),
        "precision": round(prec, 3),
        "c3_profileless_language_recall_ge_0.80": zr >= 0.80, "zig_recall": round(zr, 3),
        "c4_profile_is_data_only": "tests/test_platform_code_scanner.py::test_adding_a_language_profile_is_data_only",
        "c5_cap_and_determinism": all(s["alert_max_non_malicious_per_day"] <= 10 and s["deterministic"] for s in S),
        "c6_sarif_corroborates": all(s["sarif_corroborates"] for s in S) and sum(s["scanner_cases"] for s in S) > 0}
    with open(argv[0], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, indent=1)
    for s in S:
        print(json.dumps(s))
    print("CRITERIA", json.dumps(res["criteria"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

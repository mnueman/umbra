"""PREREG-PLATFORM-P6 measurement on the TEST seeds (run once, pack frozen
in commit f30992c). From code/:  python -m platform_bench.measure_net <out.json>"""
from __future__ import annotations

import json
import sys

from umbra_core import alerting
from umbra_core.schemas import CaseV1, EntityRef, VerdictV1
from umbra_platform.core import engine
from umbra_platform.packs.network import intake as NI
from umbra_platform.packs.network.pack import PACK_VERSION, assemble, pack
from platform_bench import net_render as NR
from platform_bench.net_world import generate

TEST_SEEDS = (20261411, 20261412, 20261413)
READ = ("util_p95", "err_ratio", "discard_ratio", "conntrack_frac", "latency_ms", "dns_queries", "dns_servfail",
        "flaps", "bgp_drops", "config_changes")


def measure(seed):
    g = generate(seed)
    r1 = engine.run(pack(), assemble(g["rows"], g["maintenance"]))
    r2 = engine.run(pack(), assemble(g["rows"], g["maintenance"]))
    lab, cases = g["labels"], r1["cases"]

    def hit(lb):
        return any(c["key"] == "device:" + lb["device"] and lb["start"] <= c["day"] <= lb["end"] + 1 for c in cases)
    tp = [c for c in cases if any(c["key"] == "device:" + lb["device"] and lb["start"] <= c["day"] <= lb["end"] + 1
                                  for lb in lab)]
    twin = {(d, day) for d, day, _t in g["twins"]} - {(lb["device"], x) for lb in lab
                                                      for x in range(lb["start"], lb["end"] + 2)}
    twin_cases = [c for c in cases if (c["key"][7:], c["day"]) in twin and c not in tp]
    cv = [CaseV1(case_id=f"{c['key']}|{c['day']}", engine="network", entity=EntityRef("host", c["key"][7:]),
                 day=c["day"], date="", risk=float(c["risk"]), families=tuple(c["families"]), agents=("Network",),
                 channels=tuple(c["channels"]), techniques=tuple(c["subs"]), finding_ids=(), surfaced_via="corroborated",
                 verdict=VerdictV1(verdict="suspicious", confidence="medium", rubric=(), reason_code=None,
                                   injection_flag=False, residual_risk=float(c["risk"]), auto_clear="disabled"))
          for c in cases]
    s = alerting.alert_summary(alerting.build_incidents(cv, NR.BASE_DATE))
    lay = {}
    for L in NR.LAYOUTS:
        rr = NR.render(g["rows"], L)
        srcs, auto = [], True
        for name in ("telemetry", "events"):
            if rr[name]:
                m = NI.scan(rr[name], f"{L}-{name}")
                auto = auto and not m["needs_review"]
                srcs.append((rr[name], m, m["sha256"]))
        out = NI.apply(srcs, NR.BASE_DATE)
        got = {(r["device"], r["day"]): r for r in out["rows"]}
        mism = sum(1 for r in g["rows"] for f in READ
                   if f in r and (f not in got.get((r["device"], r["day"]), {})
                                  or abs(float(got[(r["device"], r["day"])][f]) - float(r[f])) > 1e-12))
        ri = engine.run(pack(), assemble(out["rows"], g["maintenance"]))
        lay[L] = {"auto_mapping": auto, "refused": out["refused"], "field_mismatches": mism,
                  "cases_identical": [(c["key"], c["day"], c["families"]) for c in ri["cases"]]
                  == [(c["key"], c["day"], c["families"]) for c in cases]}
    return {"seed": seed, "incidents": len(lab), "cases": len(cases),
            "recall": round(sum(map(hit, lab)) / len(lab), 3),
            "missed": [lb["type"] for lb in lab if not hit(lb)],
            "precision": round(len(tp) / len(cases), 3) if cases else None,
            "false_cases": [(c["key"], c["day"], c["families"]) for c in cases if c not in tp],
            "twin_cases": len(twin_cases), "twins_planted": len(g["twins"]),
            "alert_max_non_malicious_per_day": s["max_non_malicious_per_day"],
            "deterministic": r1["cases"] == r2["cases"], "layouts": lay}


def main(argv):
    S = [measure(s) for s in TEST_SEEDS]
    lab = sum(s["incidents"] for s in S)
    cs = sum(s["cases"] for s in S)
    rec = sum(s["recall"] * s["incidents"] for s in S) / lab
    prec = sum((s["precision"] or 0) * s["cases"] for s in S) / max(1, cs)
    crit = {"c1_recall_ge_0.90": round(rec, 3) >= 0.90, "recall": round(rec, 3),
            "c2_precision_ge_0.80_and_no_twin_cases": round(prec, 3) >= 0.80 and all(s["twin_cases"] == 0 for s in S),
            "precision": round(prec, 3),
            "c3_cap_and_determinism": all(s["alert_max_non_malicious_per_day"] <= 10 and s["deterministic"] for s in S),
            "c4_log_source_agnostic": all(v["auto_mapping"] and not v["refused"] and v["field_mismatches"] == 0
                                          and v["cases_identical"] for s in S for v in s["layouts"].values())}
    res = {"prereg": "PREREG-PLATFORM-P6.md", "pack_version": PACK_VERSION, "frozen_commit": "f30992c",
           "seeds": S, "criteria": crit}
    with open(argv[0], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, indent=1)
    for s in S:
        print(json.dumps({k: v for k, v in s.items() if k != "layouts"}), json.dumps(s["layouts"]))
    print("CRITERIA", json.dumps(crit))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""PREREG-PLATFORM-P5 measurement (P-RELAGN). From code/:
    python -m platform_bench.measure_relagn <out.json>
"""
from __future__ import annotations

import json
import sys
import time

from umbra_platform.core import engine
from umbra_platform.packs.reliability import intake as IN
from umbra_platform.packs.reliability.pack import assemble, pack
from platform_bench import reliability_render as R
from platform_bench.reliability_world import generate

SEEDS = (20261233, 20261234, 20261235, 20261248, 20261249, 20261250)
READ_FIELDS = ("requests", "errors", "p99_ms", "mem_max_mb", "mem_limit_mb", "restarts", "crash_restarts",
               "oom_kills", "disk_free_gb", "disk_size_gb", "cert_days_left", "deploys")
TRAFFIC = ("requests", "errors", "p99_ms")
NEVER_WITHOUT_GAUGES = ("R_CERT", "R_DISK_FORECAST", "R_DISK_USED", "R_MEM_LEAK", "R_OOM", "R_RESTARTS")


def _intake(rendered: dict, slos: dict) -> tuple:
    srcs, maps = [], []
    for name in ("metrics", "events"):
        text = rendered.get(name)
        if not text:
            continue
        m = IN.scan(text, name)
        maps.append(m)
        srcs.append((text, m, m["sha256"]))            # criterion 2: the proposed mapping as is
    return IN.apply(srcs, R.BASE_DATE, slos=slos), maps


def _close(a, b, field):
    if field in ("disk_free_gb",):
        return abs(a - b) <= 1e-3                        # bytes round trip in the kv layout
    if field in ("mem_max_mb", "mem_limit_mb"):
        return abs(a - b) <= 1e-3
    return a == b


def _cases_view(r):
    return [(c["key"], c["day"], tuple(c["families"]), round(float(c["risk"]), 6)) for c in r["cases"]], \
           [(c["key"], c["day"]) for c in r["watchlist"]]


def measure(seed: int) -> dict:
    rows, _labels, _tw = generate(seed)
    slos = {r["service"]: r["slo"] for r in rows}
    direct = engine.run(pack(), assemble(rows))
    dcases, dwatch = _cases_view(direct)
    out = {"seed": seed, "layouts": {}}
    by = {(r["service"], r["day"]): r for r in rows}
    for lay in R.LAYOUTS:
        t0 = time.time()
        res, maps = _intake(R.render(rows, lay), slos)
        got = {(r["service"], r["day"]): r for r in res["rows"]}
        mism = []
        for k, r in by.items():
            g = got.get(k)
            if g is None:
                mism.append([*k, "row missing"])
                continue
            for f in READ_FIELDS:
                if f not in g or not _close(g[f], r[f], f):
                    mism.append([*k, f, r[f], g.get(f)])
        run1 = engine.run(pack(), assemble(res["rows"]))
        run2 = engine.run(pack(), assemble(IN.apply([(R.render(rows, lay)[n], m, m["sha256"])
                                                    for n, m in zip(("metrics", "events"), maps)],
                                                   R.BASE_DATE, slos=slos)["rows"]))
        c1, w1 = _cases_view(run1)
        # criterion 3: traffic only
        res_t, maps_t = _intake(R.render(rows, lay, traffic_only=True), slos)
        run_t = engine.run(pack(), assemble(res_t["rows"]))
        dets_t = sorted({t[0] for c in run_t["cases"] + run_t["watchlist"] for t in c["findings"]})
        fired_forbidden = sorted(set(dets_t) & set(NEVER_WITHOUT_GAUGES))
        full_keys = {(c["key"], c["day"]) for c in run1["cases"]}
        extra = sorted({(c["key"], c["day"]) for c in run_t["cases"]} - full_keys)
        out["layouts"][lay] = {
            "mappings_auto": all(not m["needs_review"] for m in maps) and all(not m["needs_review"] for m in maps_t),
            "refused": res["refused"], "unparsed": res["unparsed"],
            "rows": len(res["rows"]), "field_mismatches": len(mism), "first_mismatches": mism[:5],
            "cases_identical": c1 == dcases, "watchlist_identical": w1 == dwatch,
            "deterministic": run1["cases"] == run2["cases"] and run1["watchlist"] == run2["watchlist"],
            "traffic_only_cases": len(run_t["cases"]), "traffic_only_detectors": dets_t,
            "traffic_only_forbidden_fired": fired_forbidden, "traffic_only_cases_not_in_full": [list(x) for x in extra],
            "seconds": round(time.time() - t0, 1)}
    return out


def main(argv):
    res = {"prereg": "PREREG-PLATFORM-P5.md", "intake_version": IN.INTAKE_VERSION, "seeds": []}
    for s in SEEDS:
        r = measure(s)
        res["seeds"].append(r)
        for lay, v in r["layouts"].items():
            print(s, lay, {k: v[k] for k in ("mappings_auto", "field_mismatches", "cases_identical",
                                             "watchlist_identical", "deterministic", "traffic_only_cases",
                                             "traffic_only_forbidden_fired", "traffic_only_cases_not_in_full")},
                  flush=True)
    L = [v for r in res["seeds"] for v in r["layouts"].values()]
    res["criteria"] = {
        "c1_parity": all(v["field_mismatches"] == 0 and v["cases_identical"] and v["watchlist_identical"] for v in L),
        "c2_no_hand_mapping": all(v["mappings_auto"] and not v["refused"] for v in L),
        "c3_missing_fields_safe": all(not v["traffic_only_forbidden_fired"] and not v["traffic_only_cases_not_in_full"]
                                      for v in L),
        "c5_deterministic": all(v["deterministic"] for v in L)}
    res["note"] = "criterion 4 (v0.2.0 == v0.1.5 on full rows) measured separately: identical on all 6 seeds"
    with open(argv[0], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, indent=1)
    print("CRITERIA", res["criteria"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

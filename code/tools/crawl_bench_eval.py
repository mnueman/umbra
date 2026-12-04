"""P-CRAWLBENCH measurement (PREREG-v14-ADDENDUM-13). From code/:

    python tools/crawl_bench_eval.py <out.json> [seed ...]

Default seeds: the three TEST seeds. Detectors are frozen; labels are read
only after detection, verdicts and the API runs.
"""
from __future__ import annotations

import json
import sys
import time
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from umbra_core import agnostic as A  # noqa: E402
from umbra_core import infer as I  # noqa: E402
from umbra_core.api import detect_events  # noqa: E402
from umbra_core.config import DEFAULT  # noqa: E402
from umbra_core.schemas import validate_case  # noqa: E402
from umbra_val import crawl_bench as CB  # noqa: E402
from umbra_val.agnostic_eval import _ent_match, _sub_ok  # noqa: E402


def _base_for(first: str) -> str:
    b0 = date.fromisoformat(first) - timedelta(days=DEFAULT.train_days)
    return (b0 - timedelta(days=b0.weekday())).isoformat()


def measure(seed: int, layout: str, fetches: list, labels: list) -> dict:
    t0 = time.time()
    text = CB.render(fetches, layout)
    sc = I.scan(text, f"crawl-{layout}")
    m = sc["mapping"]
    ev = I.apply_mapping(text.splitlines(), m, approval=I.mapping_hash(m))["events"]
    first = CB.day_iso(CB.SCORED[0])
    mt = A.match(ev)
    finds = A.run(ev, first, mt["on"])
    cs = A.cases(finds)
    verdicts = [A.verdict(c, frozenset(), None) for c in cs]
    base = _base_for(first)
    out1 = detect_events(ev, base, {})
    out2 = detect_events(ev, base, {})
    api_cases = [c for c in out1.cases if c.engine == "agnostic"]
    api_problems = {c.case_id: validate_case(c) + ([] if c.verdict and c.verdict.auto_clear == "disabled"
                                                   else ["auto_clear not disabled"])
                    for c in api_cases}
    api_problems = {k: v for k, v in api_problems.items() if v}
    # ---- labels read from here on
    inst = []
    for lb in labels:
        ent = CB.entity_in(layout, int(lb["worker"]))
        fs = [f for f in finds if _ent_match(ent, f["entity"]) and f["day"] == lb["day"]
              and _sub_ok(lb["sub"], f["sub"])]
        cc = [c for c in cs if _ent_match(ent, c["entity"]) and c["day"] == lb["day"]
              and any(_sub_ok(lb["sub"], s) for _d, s in c["reasons"])]
        inst.append({"variant": lb["variant"], "sub": lb["sub"], "entity": ent, "day": lb["day"],
                     "representable": layout in lb["repr_in"], "evasive": layout in lb["evasive_in"],
                     "fired": bool(fs), "surfaced": bool(cc), "detectors": sorted({f["detector"] for f in fs})})
    scored = [i for i in inst if i["representable"] and not i["evasive"]]
    evas = [i for i in inst if i["representable"] and i["evasive"]]
    lab_days = {(i["entity"], i["day"]) for i in inst}
    truth = ["attack" if any(_ent_match(e, c["entity"]) and d == c["day"] for e, d in lab_days) else "other"
             for c in cs]
    vt = Counter((v["verdict"], t) for v, t in zip(verdicts, truth))
    fb = sum(1 for v, t in zip(verdicts, truth) if t == "attack" and v["verdict"] == "benign_explained")
    twin_rule = [f for f in finds if f["family"] == "rule"
                 and not any(_ent_match(e, f["entity"]) and d == f["day"] for e, d in lab_days)]
    fp = [c for c, t in zip(cs, truth) if t == "other"]
    per_variant = defaultdict(lambda: [0, 0, 0])
    for i in inst:
        if i["representable"]:
            pv = per_variant[i["variant"] + (" (evasive)" if i["evasive"] else "")]
            pv[0] += 1
            pv[1] += i["fired"]
            pv[2] += i["surfaced"]
    return {
        "seed": seed, "layout": layout, "lines": len(text.splitlines()), "events": len(ev),
        "mapping_roles": m["roles"], "classes": [c["class_uid"] for c in m["classes"]],
        "needs_review": m["needs_review"], "detectors_on": mt["on"],
        "findings": len(finds), "cases": len(cs), "cases_per_day": round(len(cs) / len(CB.SCORED), 2),
        "precision_case": round(truth.count("attack") / len(cs), 3) if cs else None,
        "recall_detector": round(sum(i["fired"] for i in scored) / len(scored), 3) if scored else None,
        "recall_case": round(sum(i["surfaced"] for i in scored) / len(scored), 3) if scored else None,
        "instances_scored": len(scored),
        "evasive_caught": f"{sum(i['surfaced'] for i in evas)}/{len(evas)}",
        "not_representable": sum(1 for i in inst if not i["representable"]),
        "rule_fires_off_label": len(twin_rule),
        "false_benign": fb,
        "verdict_by_truth": {f"{k[0]}|{k[1]}": n for k, n in sorted(vt.items())},
        "per_variant_n_fired_surfaced": {k: v for k, v in sorted(per_variant.items())},
        "fp_case_reasons": dict(Counter(r[0] for c in fp for r in c["reasons"]).most_common(10)),
        "api": {"agnostic_cases": len(api_cases), "problems": api_problems,
                "same_hash_two_runs": out1.manifest.output_sha256 == out2.manifest.output_sha256,
                "engines_run": list(out1.manifest.engines_run)},
        "seconds": round(time.time() - t0, 1)}


def main(argv: list) -> int:
    seeds = [int(s) for s in argv[2:]] or list(CB.TEST_SEEDS)
    res = {"prereg": "PREREG-v14-ADDENDUM-13.md", "runs": []}
    for s in seeds:
        fetches, labels = CB.generate(s)
        for lay in CB.LAYOUTS:
            r = measure(s, lay, fetches, labels)
            res["runs"].append(r)
            print(s, lay, "cases", r["cases"], "prec", r["precision_case"], "recall_case", r["recall_case"],
                  "rec_det", r["recall_detector"], "fb", r["false_benign"], "api_ok",
                  not r["api"]["problems"] and r["api"]["same_hash_two_runs"], r["seconds"], "s", flush=True)
    res["criteria"] = {
        "false_benign_zero": all(r["false_benign"] == 0 for r in res["runs"]),
        "api_valid_and_deterministic": all(not r["api"]["problems"] and r["api"]["same_hash_two_runs"]
                                           for r in res["runs"])}
    Path(argv[1]).write_text(json.dumps(res, indent=1, sort_keys=True, default=str) + "\n",
                             encoding="utf-8", newline="\n")
    print("criteria", res["criteria"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

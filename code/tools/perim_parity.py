"""P-PERIMWIRE measurement (PREREG-v14-ADDENDUM-10 criteria 1 to 3, with
the ADDENDUM-11 clarifications), plus the reported-only cost of the
projection. Usage, from code/:

    python tools/perim_parity.py <out.json> [seed ...]

Default seeds: the scored world 20261130 and holdouts 20261201..03.
Criterion 4 (api.detect_events) is measured by tools/perim_api_parity.py.
"""
from __future__ import annotations

import copy
import json
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from umbra_core.perim_assemble import PerimeterAssembler, assemble_perimeter  # noqa: E402
from umbra_core.perimeter import build_cases, explain, score_findings  # noqa: E402
from umbra_val.perimeter import backtest, generate_perimeter  # noqa: E402
from umbra_val.render_perimeter import (BASE_DATE, Renderer, compare, perimeter_inputs,  # noqa: E402
                                        projected_world)


def _rec_view(world: dict) -> list:
    return [(r.key, r.day, sorted((k, v) for k, v in r.f.items() if v), sorted(r.s.items()))
            for r in world["records"]]


def _bt_summary(bt: dict) -> dict:
    keys = ("cases", "cases_per_day", "precision_day", "recall_campaign", "recall_campaign_non_lone",
            "false_benign")
    return {k: bt.get(k) for k in keys if k in bt}


def measure(seed: int, order_test: bool) -> dict:
    t0 = time.time()
    gen = generate_perimeter(seed)
    inputs = perimeter_inputs(gen)
    pw = projected_world(gen)
    ren = Renderer(gen)
    asm = PerimeterAssembler(BASE_DATE, inputs)
    n_events, per_day_max = 0, 0
    subset = []
    for d, evs in ren.days():
        n_events += len(evs)
        per_day_max = max(per_day_max, len(evs))
        if order_test and 25 <= d <= 34:
            subset.extend(evs)
        random.Random(1000 * seed + d).shuffle(evs)      # within-day permutation (seed 1 family)
        asm.add_day(d, evs)
    got = asm.world()
    t_assemble = time.time() - t0
    # criterion 1
    c1 = compare(pw["records"], got["records"])
    # context conversion check (feeds criterion 2)
    ctx_ok = {k: got[k] == (tuple(pw[k]) if k == "secondaries" else pw[k])
              for k in ("inventory", "phish_sim", "secondaries", "tickets")}
    # criterion 2
    f_exp = score_findings(pw)
    f_got = score_findings(got)
    c_exp = build_cases(pw, f_exp)
    c_got = build_cases(got, f_got)
    v_exp = [explain(c, pw, None) for c in c_exp]
    v_got = [explain(c, got, None) for c in c_got]
    fk_exp, fk_got = set(f_exp), set(f_got)
    finding_diff = sum(1 for k in fk_exp | fk_got if f_exp.get(k) != f_got.get(k))
    c2 = {"findings_keys_expected": len(fk_exp), "findings_keys_got": len(fk_got),
          "finding_lists_differing": finding_diff,
          "cases_expected": len(c_exp), "cases_got": len(c_got), "cases_equal": c_exp == c_got,
          "verdicts_equal": v_exp == v_got, "context_equal": ctx_ok,
          "pass": finding_diff == 0 and c_exp == c_got and v_exp == v_got and all(ctx_ok.values())}
    out = {"seed": seed, "events": n_events, "max_events_per_day": per_day_max,
           "seconds_render_assemble": round(t_assemble, 1),
           "criterion1": dict(c1, **{"pass": c1["total_disagreements"] == 0}),
           "criterion2": c2}
    # criterion 3 (pre-declared fallback: days 25 to 34, whole-subset permutations)
    if order_test:
        base = _rec_view(assemble_perimeter(subset, BASE_DATE, inputs))
        perms = {}
        for s in (1, 2, 3):
            ev = list(subset)
            random.Random(s).shuffle(ev)
            perms[s] = _rec_view(assemble_perimeter(ev, BASE_DATE, inputs)) == base
        out["criterion3"] = {"events": len(subset), "days": "25-34", "identical": perms,
                             "pass": all(perms.values())}
    # reported, not a criterion: cost of the projection on the generator world
    g = generate_perimeter(seed)
    bt_gen = backtest(g, build_cases(g, score_findings(g)))
    gp = copy.deepcopy(g)
    exp_by = {(r.key, r.day): r for r in pw["records"]}
    for r in gp["records"]:
        pr = exp_by[(r.key, r.day)]
        for k in ("waf_req", "dns_q", "smtp_rcpt"):
            if pr.f.get(k, 0) > r.f.get(k, 0):
                r.f[k] = pr.f[k]
    bt_p = backtest(gp, build_cases(gp, score_findings(gp)))
    out["reported_projection_cost"] = {"generator_world": _bt_summary(bt_gen),
                                       "projected_world": _bt_summary(bt_p)}
    return out


def main(argv: list) -> int:
    out_path = Path(argv[1])
    seeds = [int(s) for s in argv[2:]] or [20261130, 20261201, 20261202, 20261203]
    res = {"prereg": ["PREREG-v14-ADDENDUM-10.md", "PREREG-v14-ADDENDUM-11.md"], "worlds": []}
    for i, s in enumerate(seeds):
        r = measure(s, order_test=(i == 0))
        res["worlds"].append(r)
        print(s, "events", r["events"], "c1", r["criterion1"]["pass"],
              r["criterion1"]["total_disagreements"], "c2", r["criterion2"]["pass"],
              "c3", r.get("criterion3", {}).get("pass"), flush=True)
    res["all_pass"] = all(w["criterion1"]["pass"] and w["criterion2"]["pass"]
                          and w.get("criterion3", {"pass": True})["pass"] for w in res["worlds"])
    out_path.write_text(json.dumps(res, indent=1, sort_keys=True, default=str) + "\n",
                        encoding="utf-8", newline="\n")
    print("all_pass", res["all_pass"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

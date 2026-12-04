"""P-SUSTAIN measurement (PREREG-v14-ADDENDUM-24). From code/:

    python tools/sustain_eval.py <out.json>

Endpoint scored world (DEFAULT seed) and the three validation holdout worlds.
A watchlist entry is promoted when the same entity had another watchlist
entry within SUSTAIN_WINDOW days before it; promoted cases join the real
cases in the alert economy. Labels are read only after incidents are built.
"""
from __future__ import annotations

import dataclasses
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from umbra_core import alerting as AL  # noqa: E402
from umbra_core import api  # noqa: E402
from umbra_core.config import DEFAULT  # noqa: E402
from umbra_core.schemas import VerdictV1, content_id  # noqa: E402
from umbra_val.generate import generate  # noqa: E402

SUSTAIN_WINDOW = 3
WORLD_SEEDS = (("scored", None), ("holdout_20261201", 20261201), ("holdout_20261202", 20261202),
               ("holdout_20261203", 20261203))


def promote(watchlist) -> list:
    by_ent = defaultdict(list)
    for w in watchlist:
        by_ent[AL.entity_key(w.entity)].append(w)
    out = []
    for k in sorted(by_ent):
        ws = sorted(by_ent[k], key=lambda w: (w.day, w.case_id))
        days = [w.day for w in ws]
        for w in ws:
            if any(w.day - SUSTAIN_WINDOW <= d < w.day for d in days):
                v = VerdictV1(verdict="needs_human", confidence="low", rubric=(),
                              reason_code="sustained_single_signal", injection_flag=False,
                              residual_risk=float(w.risk), auto_clear="disabled")
                out.append(dataclasses.replace(w, case_id=content_id("s", w.case_id),
                                               surfaced_via="sustained_single_signal", verdict=v))
    return out


def strict_alerted(incidents, cases_by_id, truth) -> set:
    got = set()
    for i in incidents:
        if i.status != "alert":
            continue
        events = (i.alert_day,) + tuple(i.escalation_days)
        for cid in i.case_ids:
            d = cases_by_id[cid].day
            if any(d <= e <= d + AL.QUEUE_MAX_WAIT for e in events):
                got |= truth.get(cid, set())
    return got


def world(name: str, seed) -> dict:
    t0 = time.time()
    cfg = DEFAULT if seed is None else dataclasses.replace(DEFAULT, seed=seed)
    _e, recs, regs = generate(cfg)
    out = api.detect_records(recs, regs, cfg)
    promoted = promote(out.watchlist)
    promoted2 = promote(api.detect_records(recs, regs, cfg).watchlist)
    fs = {f.finding_id: f for f in out.findings}
    base_inc = AL.build_incidents(out.cases, api.DEFAULT_BASE_DATE, findings=fs)
    new_inc = AL.build_incidents(tuple(out.cases) + tuple(promoted), api.DEFAULT_BASE_DATE, findings=fs)
    new_inc2 = AL.build_incidents(tuple(out.cases) + tuple(promoted2), api.DEFAULT_BASE_DATE, findings=fs)
    # ---- labels from here on
    rb = {(r.user_id, r.day): r for r in recs}
    eps_of, run = {}, defaultdict(int)
    for u in sorted({r.user_id for r in recs}):
        prev = None
        for d in range(cfg.n_days):
            r = rb.get((u, d))
            if r is not None and r.known_bad and d >= cfg.train_days:
                if prev != (r.attack_type, d - 1):
                    run[u] += 1
                eps_of[(u, d)] = f"{u}|{r.attack_type}|{run[u]}"
                prev = (r.attack_type, d)
    allc = tuple(out.cases) + tuple(promoted)
    truth = {c.case_id: ({eps_of[(c.entity.id, c.day)]} if (c.entity.id, c.day) in eps_of else set()) for c in allc}
    by_id = {c.case_id: c for c in allc}
    eps = set(eps_of.values())
    eps_with_case = {e for c in out.cases for e in truth[c.case_id]}
    no_case = eps - eps_with_case
    base_alerted = strict_alerted(base_inc, by_id, truth)
    new_alerted = strict_alerted(new_inc, by_id, truth)
    recovered = no_case & new_alerted
    prom_tp = sum(1 for c in promoted if truth[c.case_id])
    case_tp = sum(1 for c in out.cases if truth[c.case_id])
    s_new = AL.alert_summary(new_inc)
    s_base = AL.alert_summary(base_inc)
    n_days = cfg.n_days - cfg.train_days
    res = {
        "world": name, "seed": cfg.seed, "episodes": len(eps), "episodes_with_case": len(eps_with_case),
        "episodes_no_case": len(no_case), "watchlist": len(out.watchlist), "promoted": len(promoted),
        "promoted_precision": round(prom_tp / len(promoted), 3) if promoted else None,
        "case_precision": round(case_tp / len(out.cases), 3) if out.cases else None,
        "recovered": len(recovered), "recovered_share": round(len(recovered) / len(no_case), 3) if no_case else None,
        "recovered_episodes": sorted(recovered),
        "retention_with_case_before": round(len(base_alerted & eps_with_case) / len(eps_with_case), 4),
        "retention_with_case_after": round(len(new_alerted & eps_with_case) / len(eps_with_case), 4),
        "alert_events_per_day_before": round(s_base["alert_events"] / n_days, 2),
        "alert_events_per_day_after": round(s_new["alert_events"] / n_days, 2),
        "max_non_malicious_per_day_after": s_new["max_non_malicious_per_day"],
        "missed_due_to_cap_after": sum(s_new["missed_due_to_cap_by_day"].values()),
        "deterministic": new_inc == new_inc2 and promoted == promoted2,
        "seconds": round(time.time() - t0, 1)}
    res["criteria"] = {
        "c1_recovered_ge_25pct": res["recovered_share"] is None or res["recovered_share"] >= 0.25,
        "c2_promoted_precision_ge_case": res["promoted_precision"] is None or res["case_precision"] is None
        or res["promoted_precision"] >= res["case_precision"],
        "c3_capped_and_no_retention_loss": res["max_non_malicious_per_day_after"] <= AL.DAILY_ALERT_BUDGET
        and res["retention_with_case_after"] >= res["retention_with_case_before"],
        "c4_deterministic": res["deterministic"]}
    return res


def main(argv: list) -> int:
    res = {"prereg": "PREREG-v14-ADDENDUM-24.md", "sustain_window": SUSTAIN_WINDOW,
           "alerting_version": AL.ALERTING_VERSION, "worlds": []}
    for name, seed in WORLD_SEEDS:
        r = world(name, seed)
        res["worlds"].append(r)
        print(json.dumps({k: v for k, v in r.items() if k != "recovered_episodes"}), flush=True)
    res["all_pass"] = all(all(w["criteria"].values()) for w in res["worlds"])
    Path(argv[0]).write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("ALL PASS" if res["all_pass"] else "FAIL")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

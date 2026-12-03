"""P-ENTWIN measurement (Day 4 PM, v11): entity-window precision, W=7.

Reads the v10-pristine tree (no edits). For each world (endpoint scored /
range / 3 holdouts, perimeter scored / range / 3 holdouts) computes, in the
fixed reporting order: (1) day-level precision, (2) entity-window precision
(W=7), (3) lead/tail split of window TPs, (4) clean-entity FP count,
(5) beyond-window FP count. Window for a case on entity e day d is [d-3, d+3].
A case is a window TP if e has ANY known-bad day in that window. Lead/tail
uses the NEAREST known-bad day of e (exact beats nearest on ties).
Clean-entity FP: case on an entity with no known-bad day anywhere in the
test window (days 30-59 endpoint; all days perimeter records carry).
Day-level precision for endpoint is the standard definition (case day is a
known-bad day); for perimeter it is the existing backtest definition (case
risk window holds a finding from a known-bad day), taken from backtest().
"""
import json
import sys
from dataclasses import replace

sys.path.insert(0, "day4-pm-work/v10-pristine")

from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.validate import backtest, score_all
from umbra_val import perimeter as perim


def entwin(case_keys_days, bad_by_entity, all_entities_with_bad):
    """case_keys_days: list of (entity, day). bad_by_entity: entity -> sorted bad days."""
    n = len(case_keys_days)
    exact = lead = tail = 0
    window_tp = 0
    clean_fp = 0
    for ent, day in case_keys_days:
        bad = bad_by_entity.get(ent, [])
        if not bad:
            clean_fp += 1
            continue
        near = [b for b in bad if day - 3 <= b <= day + 3]
        if not near:
            continue
        window_tp += 1
        # nearest bad day (exact wins ties by construction of min key)
        nearest = min(near, key=lambda b: (abs(b - day), b != day))
        if nearest == day:
            exact += 1
        elif nearest > day:
            lead += 1
        else:
            tail += 1
    beyond = n - window_tp
    return {
        "cases": n,
        "window_tp": window_tp,
        "window_precision": round(window_tp / n, 4) if n else None,
        "exact": exact, "lead": lead, "tail": tail,
        "clean_entity_fp": clean_fp,
        "beyond_window_fp": beyond,
    }


def endpoint_world(seed):
    c = replace(cfg, seed=seed)
    _, records, registries = generate(c)
    run = score_all(records, registries, c)
    bt = backtest(run, records, c)
    bad = {}
    for r in records:
        if r.known_bad and r.day >= 30:
            bad.setdefault(r.user_id, []).append(r.day)
    for v in bad.values():
        v.sort()
    cases = [(cs.user_id, cs.day) for cs in run["cases"]]
    day_tp = sum(1 for (e, d) in cases if d in bad.get(e, []))
    out = entwin(cases, bad, set(bad))
    out["day_precision"] = round(day_tp / len(cases), 4) if cases else None
    out["day_precision_check_backtest"] = bt["precision_day"]
    out["day_tp"] = day_tp
    return out


def perimeter_world(seed):
    world = perim.generate_perimeter(seed)
    findings = perim.score_findings(world)
    cases = perim.build_cases(world, findings)
    bt = perim.backtest(world, cases)
    bad = {}
    for r in world["records"]:
        if r.known_bad and r.day >= perim.TRAIN_DAYS:
            bad.setdefault(r.key, []).append(r.day)
    for v in bad.values():
        v.sort()
    ck = [(cs["key"], cs["day"]) for cs in cases]
    out = entwin(ck, bad, set(bad))
    out["day_precision"] = bt["precision_day"]
    out["day_tp"] = bt["known_bad_cases"]
    return out


if __name__ == "__main__":
    out = {}
    for seed, label in [(20261130, "scored"), (20261131, "range"),
                        (20261201, "holdout_20261201"), (20261202, "holdout_20261202"),
                        (20261203, "holdout_20261203")]:
        print(f"endpoint {label} ...", flush=True)
        out[f"endpoint_{label}"] = endpoint_world(seed)
        print(f"perimeter {label} ...", flush=True)
        out[f"perimeter_{label}"] = perimeter_world(seed)
    json.dump(out, open("day4-pm-work/entwin_results.json", "w"), indent=2)
    print(json.dumps(out, indent=2))

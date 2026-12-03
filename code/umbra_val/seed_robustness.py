"""v6 (Claude Day 3 reply): holdout-seed robustness of the FROZEN config.

Why: every frozen value rests on one range world (seed 20261131) and is
scored on one world (seed 20261130). One world gives one number with no
error bar. This module re-generates the world with HOLDOUT seeds that are
never used for tuning, scores each with the frozen config exactly as
shipped (no re-tune, no retrain), and reports the spread. It is NOT the
independent range world Muse and Claude both list as open: the holdout
worlds share the generator family (same attack catalogue, same benign
noise model). It answers a narrower question honestly: is a v6 headline
number a property of the frozen design, or of seed 20261130?

Pre-registered floors (fixed before the first run, 2026-12-01): on EVERY
holdout world, precision_day >= 0.30 (PRECISION_TARGET), cases/day <=
budget, recall_entity >= 0.75, false-benign == 0, and 0 code closures.
Deterministic: seeds are constants, every run is the pure pipeline.
"""

from __future__ import annotations

from dataclasses import replace

from umbra_core.config import DEFAULT, Config

HOLDOUT_SEEDS = (20261201, 20261202, 20261203)
FLOORS = {"precision_day": 0.30, "recall_entity": 0.75}


def run_holdouts(cfg: Config = DEFAULT, seeds=HOLDOUT_SEEDS) -> dict:
    from .generate import generate
    from .validate import backtest, score_all
    rows = []
    for s in seeds:
        c = replace(cfg, seed=s)
        _, records, registries = generate(c)
        run = score_all(records, registries, c)
        bt = backtest(run, records, c)
        ri = bt["reason_informativeness"]
        quiet = {k: v for k, v in bt["recall_by_attack_type"].items()
                 if k in ("stealth", "stealth_renum", "stealth_lag",
                          "mimikatz-drop", "phant0m", "service-stop",
                          "log-full", "resize-flood", "eventlogedit")}
        row = {
            "seed": s, "cases": bt["cases"], "cases_per_day": bt["cases_per_day"],
            "precision_day": round(bt["precision_day"], 3),
            "recall_day": round(bt["recall_day"], 3),
            "recall_entity": round(bt["recall_entity"], 3),
            "known_bad_entities": bt.get("known_bad_entities"),
            "false_benign": bt["false_benign"],
            "code_closures": sum(bt["code_closures"].values()),
            "reasoned": ri["reasoned"], "reasoned_bad": ri["reasoned_bad"],
            "reasoned_bad_share": ri["reasoned_bad_share"],
            "gap_precision": bt.get("gap_precision"),
            "quiet_variant_recall": quiet,
        }
        row["floors_pass"] = (
            row["precision_day"] >= FLOORS["precision_day"]
            and row["recall_entity"] >= FLOORS["recall_entity"]
            and row["cases_per_day"] <= c.daily_case_budget
            and row["false_benign"] == 0 and row["code_closures"] == 0)
        rows.append(row)

    def spread(k):
        vals = sorted(r[k] for r in rows if r[k] is not None)
        return {"min": vals[0], "median": vals[len(vals) // 2], "max": vals[-1]} if vals else None

    return {"seeds": list(seeds), "rows": rows,
            "spread": {k: spread(k) for k in
                       ("precision_day", "recall_day", "recall_entity",
                        "cases_per_day", "reasoned_bad_share", "gap_precision")},
            "all_floors_pass": all(r["floors_pass"] for r in rows),
            "floors": FLOORS,
            "limitation": "same generator family as the scored and range "
                          "worlds; not the independent range world"}

"""v2: tune thresholds on an independent red-team RANGE world, then freeze.

Day 1 tuned the surface threshold on train days 20-29 of the scored world.
Those days hold no attacks, so the tuner could only aim at volume and fell
back to the default (Muse Day 1: "tuning on a quiet window cannot set a
threshold for a noisier test window").

v2 generates a second, fully independent synthetic world from RANGE_SEED
(different entities, base rates, victims, attack days; same generator
code) and grid-searches the gate parameters there:

  objective   maximise entity-day precision
  subject to  entity recall >= RECALL_FLOOR, false-benign rate == 0,
              cases/day <= budget
  tie-break   higher entity recall, then the lower (less strict) params

The winning parameters are frozen into config.py as constants with the
hash of the full grid record, and run.py re-runs this search and asserts
the frozen values still win (a tuning result must replay like a verdict).
The scored world (SEED) is never touched here, so its test window stays
out-of-sample. Limitation, stated: the range world comes from the same
generator, so this measures generalisation across seeds, not across
attacker behaviour the generator does not model.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from dataclasses import replace

from umbra_core.config import DEFAULT, Config
from .generate import generate
from .validate import backtest, score_all

RECALL_FLOOR = 0.85
GRID = {
    "t_surface": [15.0, 20.0, 25.0, 30.0, 35.0, 45.0],
    "min_channels": [2, 3],
    "channel_min_pct": [0.95, 0.99],
    "t_critical": [15.0, 25.0],
}


def tune(cfg: Config = DEFAULT) -> dict:
    range_cfg = replace(cfg, seed=cfg.range_seed)
    _, records, registries = generate(range_cfg)
    rows = []
    keys = sorted(GRID)
    for combo in itertools.product(*(GRID[k] for k in keys)):
        params = dict(zip(keys, combo))
        c = replace(range_cfg, **params)
        run = score_all(records, registries, c)
        bt = backtest(run, records, c)
        ok = (bt["recall_entity"] >= RECALL_FLOOR and bt["false_benign"] == 0
              and bt["cases_per_day"] <= c.daily_case_budget)
        rows.append({**params, "precision_day": bt["precision_day"],
                     "recall_entity": bt["recall_entity"],
                     "recall_day": bt["recall_day"],
                     "cases_per_day": bt["cases_per_day"], "feasible": ok})
    feasible = [r for r in rows if r["feasible"]]
    pool = feasible or rows
    best = sorted(pool, key=lambda r: (-r["precision_day"], -r["recall_entity"],
                                       r["t_surface"], r["min_channels"],
                                       r["channel_min_pct"], r["t_critical"]))[0]
    blob = json.dumps(rows, sort_keys=True).encode()
    return {"range_seed": cfg.range_seed, "recall_floor": RECALL_FLOOR,
            "grid": GRID, "n_configs": len(rows), "n_feasible": len(feasible),
            "best": best, "grid_hash": hashlib.sha256(blob).hexdigest(),
            "rows": rows}


if __name__ == "__main__":
    out = tune()
    print(json.dumps({k: v for k, v in out.items() if k != "rows"}, indent=2))
    for r in sorted(out["rows"], key=lambda r: -r["precision_day"])[:12]:
        print(r)


# --- v4: near-miss ledger window, tuned on the SAME range world ---------
# Tuned AFTER the gate grid (gate params frozen at RANGE_TUNED): this
# lever exists for recall at the 3-channel bar, so its objective is
# recall with the scorecard's precision target as a floor (not
# precision with a recall floor). Same feasibility rules otherwise.
# Selection: highest entity recall; among those, the SMALLEST window whose
# day recall is within 0.01 of the best (parsimony: a longer memory that
# buys < 1 point of day recall is not worth its precision cost).
NEAR_MISS_GRID = [0, 1, 2, 3, 5, 7]


def tune_near_miss(cfg: Config = DEFAULT) -> dict:
    from umbra_core.config import RANGE_TUNED
    range_cfg = replace(cfg, seed=cfg.range_seed, **RANGE_TUNED)
    _, records, registries = generate(range_cfg)
    rows = []
    for k in NEAR_MISS_GRID:
        c = replace(range_cfg, near_miss_window=k)
        run = score_all(records, registries, c)
        bt = backtest(run, records, c)
        ok = (bt["precision_day"] >= c.precision_target and bt["false_benign"] == 0
              and bt["cases_per_day"] <= c.daily_case_budget)
        rows.append({"near_miss_window": k, "precision_day": bt["precision_day"],
                     "recall_entity": bt["recall_entity"],
                     "recall_day": bt["recall_day"],
                     "cases_per_day": bt["cases_per_day"],
                     "near_miss_cases": bt["near_miss_cases"], "feasible": ok})
    feasible = [r for r in rows if r["feasible"]]
    pool = feasible or rows
    top_re = max(r["recall_entity"] for r in pool)
    top = [r for r in pool if r["recall_entity"] == top_re]
    top_rd = max(r["recall_day"] for r in top)
    best = sorted([r for r in top if r["recall_day"] >= top_rd - 0.01],
                  key=lambda r: r["near_miss_window"])[0]
    blob = json.dumps(rows, sort_keys=True).encode()
    return {"grid": NEAR_MISS_GRID, "rows": rows, "best": best,
            "n_feasible": len(feasible),
            "grid_hash": hashlib.sha256(blob).hexdigest()}


# --- v5: kill-chain adjacency ledger window, tuned on the SAME range world
# Tuned AFTER the gate grid and the near-miss window (tuning order is
# fixed: gate, near-miss, adjacency), with both frozen, because adjacency
# is evaluated before the union in build_cases and the two interact. If
# the near-miss window ever changes, adjacency must be re-tuned.
# Feasibility and selection follow tune_near_miss, except the objective
# is day recall (the ledger exists for marginal days): highest recall_day
# among feasible rows; among rows within 0.01 of the best recall_day,
# pick the SMALLEST window (parsimony).
ADJACENCY_GRID = [0, 1, 2, 3]


def tune_adjacency(cfg: Config = DEFAULT) -> dict:
    from umbra_core.config import RANGE_TUNED
    range_cfg = replace(cfg, seed=cfg.range_seed, **RANGE_TUNED)
    _, records, registries = generate(range_cfg)
    rows = []
    for k in ADJACENCY_GRID:
        c = replace(range_cfg, adjacency_window=k)
        run = score_all(records, registries, c)
        bt = backtest(run, records, c)
        ok = (bt["precision_day"] >= c.precision_target and bt["false_benign"] == 0
              and bt["cases_per_day"] <= c.daily_case_budget)
        rows.append({"adjacency_window": k, "precision_day": bt["precision_day"],
                     "recall_entity": bt["recall_entity"],
                     "recall_day": bt["recall_day"],
                     "cases_per_day": bt["cases_per_day"],
                     "adjacency_cases": bt["adjacency_cases"],
                     "adjacency_cases_bad": bt["adjacency_cases_bad"],
                     "feasible": ok})
    feasible = [r for r in rows if r["feasible"]]
    pool = feasible or rows
    top_rd = max(r["recall_day"] for r in pool)
    best = sorted([r for r in pool if r["recall_day"] >= top_rd - 0.01],
                  key=lambda r: r["adjacency_window"])[0]
    blob = json.dumps(rows, sort_keys=True).encode()
    return {"grid": ADJACENCY_GRID, "rows": rows, "best": best,
            "n_feasible": len(feasible),
            "grid_hash": hashlib.sha256(blob).hexdigest()}


# --- v5: gap-score sweep (gap spec section 4) ---------------------------
# Primary grid: 5 bars x 3 seq thresholds = 15 configs, plus a control
# config (bar 70, seq max 4) = the shipped v4 behaviour. The grid runs
# as a GAP-ONLY scoring pass, not 15 full runs: GapModel.fit does not
# depend on the bar, the seq threshold, or the fleet fraction, so one
# fit is reused for all configs (the fitted model is shallow-copied
# with the swept config) and re-scoring gives exactly the gap scores a
# full run would give for those configs. System effects (cases/day,
# precision) come from full-run confirmation of the top 2 only.
# The sweep runs on the RANGE world for selection, never on the scored
# world; the top 2 are then confirmed on the scored world with full runs.
GAP_SWEEP_BARS = [50, 60, 70, 80, 85]
GAP_SWEEP_SEQ_MAX = [3, 5, 10]
GAP_SWEEP_CONTROL = (70, 4)
GAP_SWEEP_FLEET_FRACTIONS = [0.4, 0.5, 0.6]
STEALTH_FAMILY_TYPES = ("stealth", "chain2", "stealth_renum", "stealth_lag",
                        "mimikatz-drop", "phant0m", "resize-flood",
                        "service-stop", "log-full", "eventlogedit")


def _gap_auroc(scored):
    """Mann-Whitney AUROC by the rank method. `scored` is a list of
    (score, user_id, day, known_bad) for test-window entity-days,
    suppressed days already excluded. Deterministic ordering: sort by
    (score, user_id, day) before ranking so ties break identically.
    Ties get averaged ranks."""
    ordered = sorted(scored, key=lambda t: (t[0], t[1], t[2]))
    n_pos = sum(1 for t in ordered if t[3])
    n_neg = len(ordered) - n_pos
    if n_pos == 0 or n_neg == 0:
        return None
    rank_sum = 0.0
    i = 0
    while i < len(ordered):
        j = i
        while j + 1 < len(ordered) and ordered[j + 1][0] == ordered[i][0]:
            j += 1
        avg_rank = (i + 1 + j + 1) / 2.0
        for k in range(i, j + 1):
            if ordered[k][3]:
                rank_sum += avg_rank
        i = j + 1
    return round((rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg), 3)


def _benign_class(rec) -> list:
    """Benign FP classes for one test day (gap spec section 4.3). A day
    can match more than one class; classes are counted independently.
    The collector-outage class is day 44 (suppression handles it)."""
    from .generate import COLLECTOR_OUTAGE_DAY
    classes = []
    if rec.day == COLLECTOR_OUTAGE_DAY:
        classes.append("outage")
    if rec.known_bad:
        return classes
    if rec.log_clears > 0 and rec.vol_log_events > 0:
        classes.append("admin_clears")
    if rec.heartbeat_missed and not rec.tamper_event and rec.vol_log_events > 0:
        classes.append("restarts")
    if 0 < rec.seq_gap_max <= 4 and not rec.tamper_event:
        classes.append("rollover")
    if rec.auditd_lost_delta > 0 and not rec.tamper_event and rec.vol_log_events > 0:
        classes.append("auditd_overflow")
    return classes


def tune_gap(cfg: Config = DEFAULT) -> dict:
    """Gap-score sweep on the range world (gap spec section 4). Returns
    the 15 grid rows plus the control row, each with gap precision,
    stealth recall, gap AUROC, TPR/FPR at the bar, and FP counts per
    benign class, plus the pre-registered decision (lowest bar with gap
    precision >= 0.80, zero benign-class FP gap days, max stealth
    recall, tie-break higher bar) and the top 2 configs for full-run
    confirmation. The decision is computed here, never hand-picked."""
    import copy as _copy
    from .generate import COLLECTOR_OUTAGE_DAY
    from .logging_channel import (GapModel, clears_last_7d_by_key,
                                  fleet_gap_fractions, fleet_tamper_by_day)
    from umbra_core.config import RANGE_TUNED
    range_cfg = replace(cfg, seed=cfg.range_seed, **RANGE_TUNED)
    _, records, _registries = generate(range_cfg)
    test = [r for r in records if range_cfg.train_days <= r.day < range_cfg.n_days]
    model = GapModel(range_cfg).fit(records, range_cfg.baseline_version)
    fleet = fleet_gap_fractions(records)
    fleet_tamper = fleet_tamper_by_day(records)
    clear_hist = clears_last_7d_by_key(records)
    # Self-check: a shallow-copied model with a replaced config must
    # score identically to a freshly fitted model under that config.
    # (Runs once, on the control config; a mismatch is a harness bug.)
    control_cfg = replace(range_cfg, gap_surface_bar=GAP_SWEEP_CONTROL[0],
                          gap_seq_rollover_max=GAP_SWEEP_CONTROL[1])
    fresh = GapModel(control_cfg).fit(records, range_cfg.baseline_version)
    probe = test[0]
    copied = _copy.copy(model)
    copied.cfg = control_cfg
    g_fresh = fresh.score(probe, fleet.get(probe.day, 0.0),
                          fleet_has_tamper=fleet_tamper.get(probe.day, False),
                          clears_last_7d=clear_hist.get((probe.user_id, probe.day), 0))
    g_copy = copied.score(probe, fleet.get(probe.day, 0.0),
                          fleet_has_tamper=fleet_tamper.get(probe.day, False),
                          clears_last_7d=clear_hist.get((probe.user_id, probe.day), 0))
    assert g_fresh.score == g_copy.score and \
        g_fresh.components == g_copy.components, \
        "gap sweep harness bug: copied model scores differ from fresh fit"

    def _score_all_under(c):
        m = _copy.copy(model)
        m.cfg = c
        out = []
        for rec in test:
            g = m.score(rec, fleet.get(rec.day, 0.0),
                        fleet_has_tamper=fleet_tamper.get(rec.day, False),
                        clears_last_7d=clear_hist.get((rec.user_id, rec.day), 0))
            out.append((rec, g))
        return out

    def _row(bar, seq_max, fleet_frac, scored):
        gap_days = [(rec, g) for rec, g in scored
                    if g.score >= bar and not g.suppressed]
        bad_gap = sum(1 for rec, _g in gap_days if rec.known_bad)
        precision = round(bad_gap / len(gap_days), 3) if gap_days else None
        stealth_days = [rec for rec, _g in scored
                        if rec.known_bad and rec.attack_type in STEALTH_FAMILY_TYPES]
        stealth_hit = sum(1 for rec, g in scored
                          if rec.known_bad and rec.attack_type in STEALTH_FAMILY_TYPES
                          and g.score >= bar and not g.suppressed)
        stealth_recall = (round(stealth_hit / len(stealth_days), 3)
                          if stealth_days else None)
        auroc_scored = [(g.score, rec.user_id, rec.day, rec.known_bad)
                        for rec, g in scored if not g.suppressed]
        auroc = _gap_auroc(auroc_scored)
        n_pos = sum(1 for rec, _g in scored if rec.known_bad)
        n_neg = sum(1 for rec, _g in scored if not rec.known_bad)
        # TPR/FPR at the bar as a threshold on gap score, over ALL
        # known-bad / benign test days (not just the stealth family).
        tpr = round(bad_gap / max(n_pos, 1), 3)
        fpr = round(sum(1 for rec, _g in gap_days if not rec.known_bad)
                    / max(n_neg, 1), 3)
        fp_classes: dict = {}
        for rec, _g in gap_days:
            if rec.known_bad:
                continue
            for cls in _benign_class(rec):
                fp_classes[cls] = fp_classes.get(cls, 0) + 1
        outage_fp = fp_classes.get("outage", 0)
        benign_fp = sum(v for k, v in fp_classes.items() if k != "outage")
        return {"gap_surface_bar": bar, "gap_seq_rollover_max": seq_max,
                "gap_fleet_suppress_fraction": fleet_frac,
                "gap_days_ge_bar": len(gap_days),
                "gap_precision": precision,
                "stealth_recall": stealth_recall,
                "stealth_hit": stealth_hit,
                "stealth_total": len(stealth_days),
                "gap_auroc": auroc,
                "tpr_at_bar": tpr, "fpr_at_bar": fpr,
                "fp_by_class": dict(sorted(fp_classes.items())),
                "fp_benign_classes": benign_fp,
                "fp_outage": outage_fp}

    rows = []
    for bar in GAP_SWEEP_BARS:
        for seq_max in GAP_SWEEP_SEQ_MAX:
            c = replace(range_cfg, gap_surface_bar=float(bar),
                        gap_seq_rollover_max=seq_max)
            rows.append(_row(bar, seq_max, c.gap_fleet_suppress_fraction,
                             _score_all_under(c)))
    c_ctrl = replace(range_cfg, gap_surface_bar=float(GAP_SWEEP_CONTROL[0]),
                     gap_seq_rollover_max=GAP_SWEEP_CONTROL[1])
    control_row = _row(GAP_SWEEP_CONTROL[0], GAP_SWEEP_CONTROL[1],
                       c_ctrl.gap_fleet_suppress_fraction,
                       _score_all_under(c_ctrl))
    control_row["control"] = True
    # Pre-registered decision rule (gap spec 4.4): lowest bar with gap
    # precision >= 0.80, zero benign-class FP gap days, max stealth
    # recall, tie-break higher bar. Seq threshold: the highest value at
    # which rollover FPs stay 0 and stealth recall does not drop.
    eligible = [r for r in rows
                if r["gap_precision"] is not None and r["gap_precision"] >= 0.80
                and r["fp_benign_classes"] == 0 and r["fp_outage"] == 0]
    decision = {"rule": "lowest bar with gap precision >= 0.80, zero "
                        "benign-class FP gap days, max stealth recall, "
                        "tie-break higher bar",
                "eligible_bars": sorted({r["gap_surface_bar"] for r in eligible}),
                "picked": None, "reason": ""}
    if eligible:
        best_recall = max(r["stealth_recall"] for r in eligible)
        cands = [r for r in eligible if r["stealth_recall"] == best_recall]
        picked = sorted(cands, key=lambda r: -r["gap_surface_bar"])[0]
        decision["picked"] = {
            "gap_surface_bar": picked["gap_surface_bar"],
            "gap_seq_rollover_max": picked["gap_seq_rollover_max"],
            "gap_precision": picked["gap_precision"],
            "stealth_recall": picked["stealth_recall"],
            "gap_auroc": picked["gap_auroc"]}
        decision["reason"] = ("lowest eligible bar by the rule; among "
                              "max-recall rows, the higher bar wins the tie-break")
    else:
        decision["reason"] = ("no bar satisfies precision >= 0.80 with zero "
                              "benign-class FP gap days; the bar stays 70 "
                              "and component weights change instead")
    # Top 2 by the rule for full-run confirmation: the picked config and
    # the next-best eligible config (highest stealth recall, then higher
    # bar); if fewer than 2 are eligible, fill with the highest-recall
    # rows overall. Fleet-fraction axis is measured separately by the
    # caller on the top 2 (0.4/0.6 vs the frozen 0.5).
    ranked = sorted(eligible, key=lambda r: (-r["stealth_recall"],
                                             -r["gap_surface_bar"],
                                             r["gap_surface_bar"]))
    top2 = ranked[:2]
    if len(top2) < 2:
        rest = sorted([r for r in rows if r not in top2],
                      key=lambda r: (-(r["stealth_recall"] or 0),
                                     -r["gap_surface_bar"]))
        top2 = (top2 + rest)[:2]
    blob = json.dumps(rows + [control_row], sort_keys=True).encode()
    return {"grid": {"bars": GAP_SWEEP_BARS, "seq_max": GAP_SWEEP_SEQ_MAX},
            "rows": rows, "control_row": control_row,
            "decision": decision,
            "top2": [{"gap_surface_bar": r["gap_surface_bar"],
                      "gap_seq_rollover_max": r["gap_seq_rollover_max"],
                      "gap_precision": r["gap_precision"],
                      "stealth_recall": r["stealth_recall"]} for r in top2],
            "grid_hash": hashlib.sha256(blob).hexdigest()}


# --- v5: forwarding-lag sweep (gap spec section 3) -----------------------
LAG_SWEEP_SET = (0, 300, 3600, 21600, 43200, 64800, 86400)


def lag_sweep(cfg: Config = DEFAULT) -> dict:
    """For each lag L in LAG_SWEEP_SET, regenerate the range world with
    fwd_lag_s=L and measure the 3 stealth_lag days: (n_total, n_visible,
    blind True/False) where blind is n_visible < RECON_INTERIOR_MIN (5),
    plus the gap score of each lag-delete day at that L. The rng5 victim
    selection and rng4 n_interior draws do not depend on L, so the same
    3 victims and n_total values recur at every L and the comparison is
    paired. Closed-form check: blindness starts when
    floor(n_total * (1 - L/86400)) < 5, approx L > 86400 * (1 - 5/n_total).
    The frozen lag stays 300 unless the sweep shows blindness at or
    below 3600 s for any victim (then the lag model itself is wrong for
    this granularity and that is reported, not tuned around)."""
    import copy as _copy
    from umbra_core.config import RANGE_TUNED, RECON_INTERIOR_MIN
    from .logging_channel import (GapModel, clears_last_7d_by_key,
                                  fleet_gap_fractions, fleet_tamper_by_day)
    per_lag = []
    blind_lag_by_victim: dict = {}
    for lag in LAG_SWEEP_SET:
        range_cfg = replace(cfg, seed=cfg.range_seed, **RANGE_TUNED,
                            fwd_lag_s=lag)
        _, records, _registries = generate(range_cfg)
        model = GapModel(range_cfg).fit(records, range_cfg.baseline_version)
        fleet = fleet_gap_fractions(records)
        fleet_tamper = fleet_tamper_by_day(records)
        clear_hist = clears_last_7d_by_key(records)
        days = []
        for rec in records:
            if rec.attack_type != "stealth_lag" or rec.day < range_cfg.train_days:
                continue
            n_visible = rec.recon_missing_interior
            n_total = n_visible + rec.recon_deleted_pre_forward
            blind = n_visible < RECON_INTERIOR_MIN
            g = model.score(rec, fleet.get(rec.day, 0.0),
                            fleet_has_tamper=fleet_tamper.get(rec.day, False),
                            clears_last_7d=clear_hist.get((rec.user_id, rec.day), 0))
            days.append({"user_id": rec.user_id, "day": rec.day,
                         "n_total": n_total, "n_visible": n_visible,
                         "n_pre": rec.recon_deleted_pre_forward,
                         "blind": blind, "gap_score": g.score,
                         "components": sorted(g.components),
                         "explanation": g.explanation_code})
            if blind and rec.user_id not in blind_lag_by_victim:
                blind_lag_by_victim[rec.user_id] = lag
        per_lag.append({"fwd_lag_s": lag,
                        "n_blind": sum(1 for d in days if d["blind"]),
                        "n_total_days": len(days), "days": days})
    return {"sweep_set": list(LAG_SWEEP_SET), "per_lag": per_lag,
            "blind_lag_by_victim": blind_lag_by_victim,
            "frozen_lag_s": cfg.fwd_lag_s,
            "blind_at_or_below_3600": any(
                lag <= 3600 for lag in blind_lag_by_victim.values())}

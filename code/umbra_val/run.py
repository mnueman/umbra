"""Umbra validation v6 - single entry point.

v6 (Claude Day 3 reply, rebuilt Day 3 reply 2): adds holdout-seed
robustness (seed_robustness.run_holdouts), the auto-clear safety inputs
(enabled flag, code closures, reason informativeness) and a three-way
warm-start scope comparison (off / broad / narrow) with the retrain gate
also reported for the SHIPPED scope (cfg.warm_start_scope).

Runs: range-tuning replay check -> generate -> fit baselines/detectors on
train window -> score test window -> triage -> backtest -> gap-exception
ON vs OFF comparison -> retrain diff (with and without quarantine) ->
retrain gate v3 (8 checks) -> determinism suite (byte-diff, frozen
replay, seed pinning, LLM-output replay, cross-process) -> stability ->
adversarial (injection + benign cover) -> SOAR playbook dry-runs ->
scorecard. Writes results.json next to this file and ui_data.json for
the UI.

`python -m umbra_val.run --skip-range` skips the ~80s range re-tune (the
frozen values are then reported as unchecked, never as checked).
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from umbra_val.config import (ADJACENCY_GRID_HASH, ADJACENCY_WINDOW,
                              DEFAULT, NEAR_MISS_GRID_HASH, NEAR_MISS_WINDOW,
                              RANGE_GRID_HASH, RANGE_TUNED, TACTICS)
from umbra_val.determinism import (cross_process, determinism_suite,
                                   llm_replay_test, replay_test, seed_pinning)
from umbra_val.generate import generate
from umbra_val.scorecard import build_scorecard
from umbra_val.soar import (ACTION_TABLE, HUMAN_ONLY_ACTIONS, PLAYBOOKS,
                            dry_run)
from umbra_val.validate import (adversarial, adversarial_llm_triage_abort,
                                backtest, benign_cover,
                                retrain_diff, retrain_gate_v3, retrain_gate_v4,
                                score_all, stability_check, triage_queue_report)

VOLATILE = ("score_wall_s", "score_s_per_10k_records", "score_cpu_s", "score_cpu_s_per_10k_records")


def _stable_view(obj):
    """results minus wall-clock fields, for the results hash.

    v12 (Claude, Day 4 3 AM reply, 2026-12-03), fixing Muse's Day 4 PM finding (a): the
    hash dropped the Efficiency entry but kept scorecard.overall and
    .weakest, so a slow or loaded machine that made Efficiency the
    weakest category changed the hash (reproduced here: run 1 of v11 on
    a cell shared with the test suite scored 60.9, weakest Efficiency,
    hash db1ca87f, with every other number identical). The stable view
    now replaces overall / weakest with their values over the
    non-wall-clock categories. The headline overall in results.json is
    unchanged; only what the hash reads changed."""
    if isinstance(obj, dict) and {"categories", "overall", "weakest"} <= set(obj) \
            and isinstance(obj["categories"], dict):
        cats = {k: v for k, v in obj["categories"].items() if k != "Efficiency"}
        scores = {k: (v["score"] if isinstance(v, dict) else v) for k, v in cats.items()}
        lo = min(scores.values()) if scores else None
        return {"categories": _stable_view(cats), "overall_excl_wallclock": lo,
                "weakest_excl_wallclock": sorted(k for k, v in scores.items() if v == lo)[0] if scores else None}
    if isinstance(obj, dict):
        return {k: _stable_view(v) for k, v in obj.items() if k not in VOLATILE
                and k != "Efficiency"}
    if isinstance(obj, list):
        return [_stable_view(v) for v in obj]
    return obj


def ui_export(run, records) -> dict:
    """Top cases + coverage for the UI (deterministic order)."""
    recs = {(r.user_id, r.day): r for r in records}
    rows = []
    for c, v in zip(run["cases"], run["verdicts"]):
        r = recs[(c.user_id, c.day)]
        rows.append({
            "user": c.user_id, "day": c.day, "risk": round(c.risk, 1),
            "residual": round(v.residual_risk, 1), "verdict": v.verdict,
            "auto_clear": v.auto_clear, "reason": v.reason_code,
            "channels": sorted(c.channels), "families": sorted(c.families),
            "tactics": sorted(c.tactics), "injection": v.injection_flag,
            "gap_score": round(c.gap_score, 1), "gap_exception": c.gap_exception,
            "gap_explanation": c.gap_explanation,
            "near_miss": c.near_miss, "near_miss_link": c.near_miss_link,
            "adjacency": c.adjacency, "adjacency_link": c.adjacency_link,
            "adjacency_pair": c.adjacency_pair,
            "carryover_points": c.carryover_points,
            "carryover_from": c.carryover_from,
            "triage_queue": c.triage_queue,
            "privileged": c.privileged or c.critical,
            "explained": v.explained,
            "findings": [{"id": f.detector_id, "family": f.family,
                          "channel": f.channel, "tactic": f.tactic,
                          "technique": f.technique, "pct": round(f.pct, 3),
                          "day": f.day, "ev": f.evidence_ids[0]}
                         for f in sorted(c.window, key=lambda f: (f.day, -f.pct, f.detector_id))],
            "truth": r.attack_type if r.known_bad else "",
        })
    return {"cases": rows,
            "tactics": [{"tactic": t, "id": i, "techniques": te, "subs": su}
                        for t, i, te, su in TACTICS]}



# v7 (Claude, Day 3 reply 2): the 15-agent table. Endpoint attack types map
# to the tactic agent that owns them (generator semantics); cov_* variants
# map through coverage_measured.per_sub. Counts are what the harness
# measured: recall is surfaced/injected at the unit the backtest reports
# (attack-type day counts for the endpoint world, campaigns for the
# perimeter world). Precision is known-bad cases / cases carrying a finding
# of that tactic. Nothing here is estimated.
ATTACK_TYPE_TACTIC = {
    "spray": "Credential Access", "lsass": "Credential Access",
    "mimikatz-drop": "Credential Access", "persist": "Persistence",
    "privesc": "Privilege Escalation", "ramp": "Exfiltration",
    "slowramp": "Exfiltration", "exfil": "Exfiltration", "collect": "Collection",
    "rdp": "Lateral Movement", "impact": "Impact",
    "eventlogedit": "Impair Defenses", "log-full": "Impair Defenses",
    "phant0m": "Impair Defenses", "resize-flood": "Impair Defenses",
    "service-stop": "Impair Defenses", "stealth": "Stealth",
    "stealth_lag": "Stealth", "stealth_renum": "Stealth",
    "chain": "Execution", "chain2": "Discovery",
}


def agent_table(bt, perim, run=None, depth=None, impair=None, cov=None,
                depth4=None) -> list:
    from umbra_val.perimeter import tactic_of
    from umbra_val.scorecard import coverage_pairs
    cp = coverage_pairs(perim["claimed"], sorted(set((depth or {}).get("claims", ()))
                                                 | set((impair or {}).get("claims", ()))),
                        (cov or {}).get("claims", ()),
                        (depth4 or {}).get("claims", ()))
    rows = {t: {"tactic": t, "id": i, "variants": 0, "hit": 0, "inj": 0,
                "cases": 0, "bad_cases": 0, "false_benign": 0, "weak": None}
            for t, i, _, _ in TACTICS}
    per_sub = bt["coverage_measured"]["per_sub"]
    for at, frac in sorted(bt["recall_by_attack_type"].items()):
        h, n = (int(x) for x in frac.split("/"))
        if at.startswith("cov_"):
            sub = at[4:].replace("_", ".")
            tacs = per_sub.get(sub, {}).get("tactics", [])
        else:
            tacs = [ATTACK_TYPE_TACTIC.get(at, "")]
        for t in tacs:
            if t not in rows:
                continue
            r = rows[t]
            r["variants"] += 1
            r["hit"] += h
            r["inj"] += n
            rate = h / n if n else 1.0
            if r["weak"] is None or rate < r["weak"][1]:
                r["weak"] = (at, rate, frac)
    for c in perim["backtest"]["campaigns"]:
        if c["sub"] == "ADV":
            continue
        t = tactic_of(c["sub"])
        r = rows[t]
        r["variants"] += 1
        r["hit"] += int(c["recalled"])
        r["inj"] += 1
    for v in ((depth or {}).get("per_variant", [])
              + (impair or {}).get("per_variant", [])
              + (cov or {}).get("per_variant", [])):
        if v["sub"].startswith("T1059"):
            t = "Execution"
        elif v["sub"].startswith("T1003"):
            t = "Credential Access"
        elif v["sub"] in ("T1556.002", "T1556.003", "T1556.008",
                          "T1098.004", "T1505.003"):
            t = "Persistence"
        elif v["sub"] in ("T1134.004", "T1548.006"):
            t = "Privilege Escalation"
        else:
            t = "Impair Defenses"
        r = rows[t]
        r["variants"] += 1
        r["hit"] += int(v["fired"] and v["surfaced"])
        r["inj"] += 1
    perim_by_tac = {}
    for c in perim["backtest"]["campaigns"]:
        if c["sub"] == "ADV":
            continue
        perim_by_tac.setdefault(tactic_of(c["sub"]), {}).setdefault(c["sub"], [0, 0])
        perim_by_tac[tactic_of(c["sub"])][c["sub"]][0] += int(c["recalled"])
        perim_by_tac[tactic_of(c["sub"])][c["sub"]][1] += 1
    for t, subs in perim_by_tac.items():
        worst = min(sorted(subs), key=lambda s: subs[s][0] / subs[s][1])
        rate = subs[worst][0] / subs[worst][1]
        if rows[t]["weak"] is None or rate < rows[t]["weak"][1]:
            rows[t]["weak"] = (worst, rate, f"{subs[worst][0]}/{subs[worst][1]} variants")
    if run is not None:
        for c, v in zip(run["cases"], run["verdicts"]):
            for t in sorted(set(c.tactics)):
                if t in rows:
                    rows[t]["cases"] += 1
                    rows[t]["bad_cases"] += int(c.known_bad)
                    rows[t]["false_benign"] += int(c.known_bad and v.verdict == "benign_explained")
    for c in perim["cases_ui"]:
        for t in sorted({tactic_of(s) for s in c["subs"]}):
            rows[t]["cases"] += 1
            bad = bool(c["truth"]) and ":" in c["truth"]
            rows[t]["bad_cases"] += int(bad)
            rows[t]["false_benign"] += int(bad and c["verdict"] == "benign_explained")
    out = []
    for t, _, _, _ in TACTICS:
        r = rows[t]
        live = t in cp["live"]
        out.append({
            "tactic": t, "id": r["id"], "status": "live" if live else "gap",
            "subs": cp["per_tactic"].get(t, 0), "variants": r["variants"],
            "recall": round(r["hit"] / r["inj"], 3) if r["inj"] else None,
            "recall_frac": f"{r['hit']}/{r['inj']}",
            "precision": round(r["bad_cases"] / r["cases"], 3) if r["cases"] else None,
            "cases": r["cases"], "false_benign": r["false_benign"],
            "weakest": (f"{r['weak'][0]} {r['weak'][2]}" if r["weak"] else "no injected variant")})
    return out


def _onboarding() -> dict:
    """v10: raw-line onboarding of the bundled sample sources (15 formats)."""
    from umbra_val.ocsf import sample_report
    return sample_report()


def _roundtrip(cfg, records) -> dict:
    """v10: raw round-trip parity on every known-bad test day plus the
    first 600 clean test days (UI only; not part of the results hash)."""
    from umbra_val.roundtrip import parity
    test = [r for r in records if r.day >= cfg.train_days]
    sel = [r for r in test if r.known_bad] + [r for r in test if not r.known_bad][:600]
    p = parity(sel)
    return {k: p[k] for k in ("entity_days", "lines", "unparsed", "per_field_match",
                              "not_roundtripped")}


def _scenarios() -> dict:
    from umbra_val.source_map import scenario_table
    return scenario_table()


def _c3_depth(cfg) -> dict:
    """v10 R3: the v9 Execution / Credential Access depth claims under
    the C3 leg (a case within lag 2 whose window or findings carry the
    sub's own rule finding). Reported only; the v9 claim rule still
    scores these subs until Muse decides C3."""
    from umbra_val.exec_cred import (CRED_SUBS, DEPTH_SUBS, TACTIC_OF_DEPTH,
                                     depth_world)
    from umbra_val.validate import score_all
    records, registries, injected, dcfg = depth_world(cfg)
    run = score_all(records, registries, dcfg)
    det_of = {s: ("rule_cred_dump" if s in CRED_SUBS else "rule_interp_exec")
              for s in DEPTH_SUBS}
    case_at = {}
    for c in run["cases"]:
        case_at.setdefault((c.user_id, c.day), []).append(c)
    per_sub = {s: {"variants": 0, "c3": 0, "surfaced": 0} for s in DEPTH_SUBS}
    for (u, d, sub, _vid, _tag) in injected:
        per_sub[sub]["variants"] += 1
        surf = c3 = False
        for k in range(3):
            for c in case_at.get((u, d + k), []):
                surf = True
                if any(f.detector_id == det_of[sub] and f.sub_technique == sub
                       for f in list(c.window) + list(c.findings)):
                    c3 = True
        per_sub[sub]["surfaced"] += int(surf)
        per_sub[sub]["c3"] += int(c3)
    c3_claims = sorted(s for s, v in per_sub.items() if v["c3"] >= 1)
    return {"per_sub": per_sub, "c3_claims": c3_claims,
            "summary": {"subs": len(DEPTH_SUBS), "c3_claimable": len(c3_claims),
                        "variants": sum(v["variants"] for v in per_sub.values()),
                        "variant_c3": sum(v["c3"] for v in per_sub.values()),
                        "variant_surfaced": sum(v["surfaced"] for v in per_sub.values()),
                        "by_tactic": {t: sum(1 for s in c3_claims if TACTIC_OF_DEPTH[s] == t)
                                      for t in ("Execution", "Credential Access")}}}


def main(skip_range: bool = False) -> dict:
    cfg = DEFAULT
    # v5 triage fast-path kill switch (gate spec 4.8): if a previous run
    # recorded QA agreement < 0.90 it wrote the TRIAGE_FAST_PATH_PAUSED
    # flag file; the fast path then starts DISABLED until a human removes
    # the file. The cap is never silently re-enabled.
    here = Path(__file__).resolve().parent
    pause_flag = here / "TRIAGE_FAST_PATH_PAUSED"
    fast_path_started_paused = False
    if pause_flag.exists():
        from dataclasses import replace as _replace_flag
        cfg = _replace_flag(cfg, triage_fast_path_enabled=False)
        fast_path_started_paused = True
    range_check = {"checked": False, "frozen": RANGE_TUNED,
                   "frozen_grid_hash": RANGE_GRID_HASH}
    if not skip_range:
        from umbra_val.tune_range import tune
        t = tune(cfg)
        best = {k: t["best"][k] for k in RANGE_TUNED}
        range_check.update({
            "checked": True, "rerun_best": t["best"], "n_feasible": t["n_feasible"],
            "rerun_grid_hash": t["grid_hash"],
            "frozen_values_still_win": best == RANGE_TUNED,
            "grid_hash_identical": t["grid_hash"] == RANGE_GRID_HASH})
        # v4: near-miss window search replays too.
        from umbra_val.tune_range import tune_near_miss
        nm = tune_near_miss(cfg)
        range_check.update({
            "near_miss_rows": nm["rows"], "near_miss_best": nm["best"],
            "near_miss_frozen": NEAR_MISS_WINDOW,
            "near_miss_grid_hash": nm["grid_hash"],
            "near_miss_frozen_still_wins":
                nm["best"]["near_miss_window"] == NEAR_MISS_WINDOW,
            "near_miss_grid_hash_identical": nm["grid_hash"] == NEAR_MISS_GRID_HASH})
        # v5: adjacency window search replays too (tuned after the gate
        # grid and the near-miss window, with both frozen).
        from umbra_val.tune_range import tune_adjacency
        adj_tune = tune_adjacency(cfg)
        range_check.update({
            "adjacency_rows": adj_tune["rows"], "adjacency_best": adj_tune["best"],
            "adjacency_frozen": ADJACENCY_WINDOW,
            "adjacency_grid_hash": adj_tune["grid_hash"],
            "adjacency_frozen_still_wins":
                adj_tune["best"]["adjacency_window"] == ADJACENCY_WINDOW,
            "adjacency_grid_hash_identical":
                adj_tune["grid_hash"] == ADJACENCY_GRID_HASH})
        # v5: gap-score sweep replays too (gap-only pass, no full runs).
        from umbra_val.tune_range import tune_gap
        gap_tune = tune_gap(cfg)
        gap_pick = gap_tune["decision"].get("picked")
        # The pre-registered rule (gap spec 4.4) has two winning shapes:
        # a picked bar (frozen must equal it) or NO eligible bar, in
        # which case the bar stays at the fallback 70 / seq max 4. An
        # empty pick is a decision, not a replay failure.
        gap_still_wins = (
            (gap_pick is not None
             and gap_pick.get("gap_surface_bar") == cfg.gap_surface_bar
             and gap_pick.get("gap_seq_rollover_max") == cfg.gap_seq_rollover_max)
            or (gap_pick is None and cfg.gap_surface_bar == 70.0
                and cfg.gap_seq_rollover_max == 4))
        range_check.update({
            "gap_sweep_rows": gap_tune["rows"],
            "gap_sweep_control_row": gap_tune["control_row"],
            "gap_sweep_decision": gap_tune["decision"],
            "gap_sweep_top2": gap_tune["top2"],
            "gap_sweep_grid_hash": gap_tune["grid_hash"],
            "gap_frozen_bar": cfg.gap_surface_bar,
            "gap_frozen_seq_max": cfg.gap_seq_rollover_max,
            "gap_frozen_still_wins": gap_still_wins})
    entities, records, registries = generate(cfg)
    run = score_all(records, registries, cfg)
    bt = backtest(run, records, cfg)
    # v8: signal bus (Day 4, comms-spec.md + B5-B9). Built from the scored
    # run; the migration test (tests/test_signals.py::test_migration_
    # five_worlds) proves the bus fold reproduces the v7 risk numbers
    # exactly on all 5 worlds (scored + 3 holdouts + range) before this
    # wiring ships. The bus is infrastructure: it adds measurements, it
    # does not change any score (prereg D4, expected effect zero).
    from umbra_val.signals import build_bus, bus_measurements
    bus = build_bus(run, records, cfg)
    bus_m = bus_measurements(bus, run, records, cfg)
    # v3: gap-exception control - same world, exception OFF. The ONLY
    # difference from `run` is cfg.gap_exception, so the stealth-recall
    # delta is the exception path's measured effect, nothing else.
    from dataclasses import replace as _replace
    run_off = score_all(records, registries,
                        _replace(cfg, gap_exception=False))
    bt_off = backtest(run_off, records, cfg)
    gap_comparison = {
        "exception_on": {
            "cases": bt["cases"], "cases_per_day": bt["cases_per_day"],
            "precision_day": bt["precision_day"],
            "recall_by_attack_type": bt["recall_by_attack_type"],
            "gap_exception_cases": bt["gap_exception_cases"],
            "gap_precision": bt["gap_precision"],
            "gap_days_ge70": bt["gap_days_ge70"],
            "gap_exception_cases_on_outage_day":
                bt["gap_exception_cases_on_outage_day"]},
        "exception_off": {
            "cases": bt_off["cases"], "cases_per_day": bt_off["cases_per_day"],
            "precision_day": bt_off["precision_day"],
            "recall_by_attack_type": bt_off["recall_by_attack_type"],
            "gap_exception_cases": bt_off["gap_exception_cases"],
            "gap_precision": bt_off["gap_precision"],
            "gap_days_ge70": bt_off["gap_days_ge70"],
            "gap_exception_cases_on_outage_day":
                bt_off["gap_exception_cases_on_outage_day"]},
    }
    n_bad_triaged = bt["known_bad_cases_triaged"]  # v4: surfaced + shadow
    # v5: adjacency ON vs OFF comparison (spec 1.6). The ONLY difference
    # is the adjacency window, so the delta is the adjacency path's
    # measured effect.
    run_adj_off = score_all(records, registries,
                            _replace(cfg, adjacency_window=0))
    bt_adj_off = backtest(run_adj_off, records, cfg)
    adjacency_comparison = {
        "on": {
            "cases": bt["cases"], "cases_per_day": bt["cases_per_day"],
            "precision_day": bt["precision_day"],
            "recall_day": bt["recall_day"],
            "recall_entity": bt["recall_entity"],
            "recall_by_attack_type": bt["recall_by_attack_type"],
            "adjacency_cases": bt["adjacency_cases"],
            "adjacency_cases_bad": bt["adjacency_cases_bad"]},
        "off": {
            "cases": bt_adj_off["cases"],
            "cases_per_day": bt_adj_off["cases_per_day"],
            "precision_day": bt_adj_off["precision_day"],
            "recall_day": bt_adj_off["recall_day"],
            "recall_entity": bt_adj_off["recall_entity"],
            "recall_by_attack_type": bt_adj_off["recall_by_attack_type"],
            "adjacency_cases": bt_adj_off["adjacency_cases"],
            "adjacency_cases_bad": bt_adj_off["adjacency_cases_bad"]},
    }
    stab = stability_check(records, registries, cfg)
    det = determinism_suite(records, registries, cfg)
    replay = replay_test(records, registries, cfg)
    seeds = seed_pinning(records, cfg)
    llm_rep = llm_replay_test(records, registries, cfg)
    xproc = cross_process()
    det_checks = {
        "byte_identical_rerun": det["identical"],
        "frozen_baseline_replay": replay["frozen_replay_identical"],
        "seed_pinned_retrain": seeds["identical"],
        "llm_output_replay": llm_rep["replay_identical"],
        "cross_process_hashseed": xproc["identical"],
    }
    if range_check["checked"]:
        det_checks["range_tuning_replay"] = (
            range_check["frozen_values_still_win"]
            and range_check["grid_hash_identical"]
            and range_check["near_miss_frozen_still_wins"]
            and range_check["near_miss_grid_hash_identical"]
            and range_check["adjacency_frozen_still_wins"]
            and range_check["adjacency_grid_hash_identical"]
            and range_check["gap_frozen_still_wins"])
    # v5: share one _retrain_runs per quarantine setting across
    # retrain_diff and both gates (same inputs, same outputs, fewer runs).
    from umbra_val.validate import _hash_outputs, _retrain_runs
    runs_q = _retrain_runs(records, registries, cfg, True)
    runs_noq = _retrain_runs(records, registries, cfg, False)
    rd = retrain_diff(records, registries, cfg, quarantine=True, runs=runs_q)
    rd_off = retrain_diff(records, registries, cfg, quarantine=False, runs=runs_noq)
    gate_v3 = retrain_gate_v3(records, registries, cfg, runs=runs_q)
    gate_v4 = retrain_gate_v4(records, registries, cfg, runs=runs_q)
    # v5 warm-start OFF vs ON comparison (gate spec 3.4). The OFF run is
    # the gate run above; the ON run rebuilds the challenger with
    # champion baselines for quarantined entities. Determinism with
    # warm-start ON (criterion vi) is checked by re-running the
    # challenger once and comparing the output hash.
    runs_ws = _retrain_runs(records, registries, cfg, True, warm_start=True)
    gate_v4_ws = retrain_gate_v4(records, registries, cfg, runs=runs_ws)
    ws_chall_again = score_all(
        records, registries, cfg, train_days=40, train_start=10,
        prior=runs_ws["champion"]["baselines"],
        quarantine=runs_ws["quarantine"], warm_start=True)
    ws_deterministic = _hash_outputs(
        ws_chall_again["cases"], ws_chall_again["verdicts"]) == _hash_outputs(
        runs_ws["challenger"]["cases"], runs_ws["challenger"]["verdicts"])

    runs_ws_narrow = _retrain_runs(records, registries, cfg, True,
                                   warm_start="narrow")
    gate_v4_ws_narrow = retrain_gate_v4(records, registries, cfg,
                                        runs=runs_ws_narrow)
    scope_runs = {"off": (runs_q, gate_v4), "broad": (runs_ws, gate_v4_ws),
                  "narrow": (runs_ws_narrow, gate_v4_ws_narrow)}
    shipped_scope = cfg.warm_start_scope
    gate_v4_shipped = scope_runs[shipped_scope][1]

    def _lost_keys(runs):
        keys_c = {(c.user_id, c.day) for c in runs["champion"]["cases"] if c.day >= 40}
        keys_n = {(c.user_id, c.day) for c in runs["challenger"]["cases"] if c.day >= 40}
        bad = {(r.user_id, r.day) for r in records if r.known_bad and r.day >= 40}
        return sorted(f"{u}:{d}" for u, d in (keys_c - keys_n) & bad)

    def _gate_summary(g):
        ch1 = g["checks"]["1_lost_known_bad_sliced"]["detail"]
        return {
            "ship": g["ship"], "n_pass": g["n_pass"], "n_checks": g["n_checks"],
            "lost_known_bad": g["checks"]["1_lost_known_bad_sliced"]["measured"],
            "lost_entities": g["checks"]["1b_lost_entities"]["measured"],
            "recall_entity_challenger":
                g["challenger_stats_days40_59"]["recall_entity"],
            "precision_day_challenger":
                g["challenger_stats_days40_59"]["precision_day"],
            "checks_5_8_pass": all(
                g["checks"][k]["pass"] for k in
                ("5_quarantine_coverage", "6_ramp_suspect_in_training",
                 "7_feature_drift_psi", "8_score_distribution")),
            "non_ramp_lost": len(ch1["non_ramp_lost"]),
            "ramp_tail_lost": len(ch1["ramp_tail_lost"]),
            "warm_started_entities": g.get("warm_started_entities", []),
        }

    ws_off, ws_on = _gate_summary(gate_v4), _gate_summary(gate_v4_ws)
    lost_off, lost_on = _lost_keys(runs_q), _lost_keys(runs_ws)
    ws_ship = (
        len(lost_off) - len(lost_on) >= 5
        and set(gate_v4_ws["checks"]["1b_lost_entities"]["detail"])
        <= set(gate_v4["checks"]["1b_lost_entities"]["detail"])
        and ws_on["recall_entity_challenger"] >= ws_off["recall_entity_challenger"]
        and ws_on["precision_day_challenger"] >= 0.30
        and ws_on["precision_day_challenger"]
        >= gate_v4["champion_stats_days40_59"]["precision_day"] - 0.05
        and ws_on["checks_5_8_pass"]
        and ws_deterministic)
    ws_narrow = _gate_summary(gate_v4_ws_narrow)
    lost_narrow = _lost_keys(runs_ws_narrow)
    warm_start_comparison = {
        "off": ws_off, "on": ws_on, "narrow": ws_narrow,
        "lost_known_bad_narrow": lost_narrow,
        "lost_counts": {"off": len(lost_off), "broad": len(lost_on),
                        "narrow": len(lost_narrow)},
        "shipped_scope": shipped_scope,
        "lost_known_bad_off": lost_off, "lost_known_bad_on": lost_on,
        "recovered_days": sorted(set(lost_off) - set(lost_on)),
        "newly_lost_days": sorted(set(lost_on) - set(lost_off)),
        "deterministic_on": ws_deterministic,
        "ship_warm_start": ws_ship,
        "ship_criteria": "section 3.5: (i) >= 5 lost days recovered, "
                         "(ii) no new entity-level loss, (iii) challenger "
                         "recall_entity does not drop, (iv) challenger "
                         "precision_day >= 0.30 and >= champion - 0.05, "
                         "(v) checks 5-8 pass, (vi) deterministic ON",
    }
    # v3: SOAR playbook dry-runs (research §D.6) - no action executes.
    soar_dry = {}
    for pb_id in sorted(PLAYBOOKS):
        plan = dry_run(pb_id, f"dryrun-{pb_id}", "dryrun-target")
        soar_dry[pb_id] = {
            "plan": plan,
            "tier2_in_plan": [p_["action"] for p_ in plan if p_["tier"] == 2],
            "tier1_without_rollback": [
                p_["action"] for p_ in plan
                if p_["tier"] == 1 and not p_["rollback"]],
            "human_only_reachable": [
                a for a in HUMAN_ONLY_ACTIONS if a in ACTION_TABLE],
        }
    adv = adversarial(records, registries, cfg)
    cover = benign_cover(records, registries, cfg)
    # v8 (Day 4, P7): ADV:llm_triage_abort, MITRE T1685.007. New results
    # field: adversarial_llm_triage_abort, with per-variant and total
    # injection counts, escalations and completion-record integrity.
    abort_res = adversarial_llm_triage_abort(records, registries, cfg)
    # v5 auto-clear evidence (gate spec 4.6-4.7): parts 1, 2, 4 from the
    # triage queue report, part 3 from the extended benign cover, part 5
    # from the QA sample. The scorecard's NO-INPUT GUARD scores 0 when
    # the queue is empty or any part fails.
    tq = triage_queue_report(run, records, cfg)
    part3 = (cover["triage_known_bad_cleared"] == 0
             and cover["known_bad_benign_explained"] == 0
             and cover["shadow_known_bad_benign_explained"] == 0)
    qa = run["triage_qa"]
    part5 = (qa.get("sampled", 0) > 0 and qa.get("agreement") is not None
             and qa["agreement"] >= 0.90)
    auto_clear_evidence = {
        "enabled": cfg.auto_clear_enabled,
        "code_closures": bt["code_closures"],
        "reason_informativeness": bt["reason_informativeness"],
        "entries": bt["triage_queue_entries"],
        "cleared": bt["triage_queue_cleared"],
        "escalated": bt["triage_queue_escalated"],
        "promoted_to_case": bt["triage_queue_promoted_to_case"],
        "pending": bt["triage_queue_pending"],
        "clear_rate": bt["triage_clear_rate"],
        "known_bad_cleared": bt["triage_known_bad_cleared"],
        "qa_sampled": bt["triage_qa_sampled"],
        "qa_agreement": bt["triage_qa_agreement"],
        "parts": {**tq["parts"], "3_known_bad_never_clear": part3, "5_qa": part5},
        "detail": tq["detail"],
        "cover": {k: cover[k] for k in
                  ("triage_known_bad_entered", "triage_known_bad_cleared",
                   "triage_known_bad_outcomes", "covered_ramp_routing")},
    }
    from umbra_val.scorecard import score_auto_clear_evidence as _sace
    ace_score, ace_math = _sace(auto_clear_evidence)
    auto_clear_evidence["proven"] = ace_score == 100.0
    auto_clear_evidence["score"] = ace_score
    auto_clear_evidence["math"] = ace_math
    # v5 kill switch (gate spec 4.8): QA agreement < 0.90 pauses the fast
    # path for the NEXT run (flag file; a human removes it). This run's
    # queue was already evaluated, so the pause applies forward only.
    fast_path_paused = False
    if qa.get("agreement") is not None and qa["agreement"] < 0.90:
        pause_flag.write_text(
            json.dumps({"qa_agreement": qa["agreement"],
                        "qa_sampled": qa.get("sampled"),
                        "reason": "QA agreement below 0.90; fast path paused "
                                  "until a human reviews it"}, indent=2))
        fast_path_paused = True
    from umbra_val.seed_robustness import run_holdouts
    holdouts = run_holdouts(cfg)
    # v7 (Claude, Day 3 reply 2): perimeter agents (Recon, Resource
    # Development, plus network subs of Initial Access, C2, Exfiltration)
    # on their own seeded world; frozen gate replayed on the range world.
    from umbra_val.perimeter import perimeter_suite
    perim = perimeter_suite(cfg.seed, cfg.range_seed)
    det_checks["perimeter_identical_rerun"] = perim["determinism"]["identical"]
    det_checks["perimeter_frozen_gate_replay"] = perim["frozen_replay_ok"]
    # v9 (Claude, Day 4 reply): Execution / Credential Access depth world
    # (exec_cred.py). Measured twice; the two canonical dumps must match.
    from umbra_val.exec_cred import measure as depth_measure
    depth = depth_measure(cfg)
    depth2 = depth_measure(cfg)
    _dj = lambda d: hashlib.sha256(json.dumps(d, sort_keys=True, default=str).encode()).hexdigest()
    depth["hash"] = _dj(depth)
    det_checks["depth_identical_rerun"] = depth["hash"] == _dj(depth2)
    # v10 (Claude, Day 4 3 PM continuation, PREREG-v10 R2/R3): Impair
    # Defenses depth world with planted benign twins and the C3 leg,
    # measured twice, plus the no-bundle ablation arm. The depth claims
    # the scorecard counts are the v9 exec/cred claims (unchanged rule)
    # plus the impair claims (C3 rule).
    from umbra_val.exec_cred import twin_worlds as _tw
    from umbra_val.impair import evasion_table as impair_evasion
    from umbra_val.impair import measure as impair_measure
    from umbra_val.lsass_tool import evasion_table as lsass_evasion
    _worlds = _tw(cfg)
    impair = impair_measure(cfg, bundle=True, worlds=_worlds)
    impair2 = impair_measure(cfg, bundle=True, worlds=_worlds)
    impair_nb = impair_measure(cfg, bundle=False, worlds=_worlds)
    impair["hash"] = _dj(impair)
    det_checks["impair_identical_rerun"] = impair["hash"] == _dj(impair2)
    impair["ablation_no_bundle"] = {k: impair_nb[k] for k in (
        "variant_fired", "variant_surfaced", "variant_c3", "claims", "backtest")}
    impair["evasion"] = impair_evasion()
    impair["lsass_tool_evasion"] = lsass_evasion()
    # R3: v9 depth claims re-measured under the C3 leg (reported only).
    depth["c3_remeasure"] = _c3_depth(cfg)
    # v11 P-COV (Day 4 PM, prereg-v11 P-COV): coverage ranks 15-17
    # depth world with planted benign twins and the C3 leg, measured
    # twice. The depth claims the scorecard counts are the v9 exec/cred
    # claims plus the impair claims plus the cov claims (C3 rule).
    from umbra_val.cov1517 import measure as cov_measure
    cov = cov_measure(cfg, worlds=_worlds)
    cov2 = cov_measure(cfg, worlds=_worlds)
    cov["hash"] = _dj(cov)
    det_checks["cov_identical_rerun"] = cov["hash"] == _dj(cov2)
    # v14 P-DEPTH4 (PREREG-v14-ADDENDUM-4): Discovery / Lateral Movement /
    # Collection / Impact depth world, measured twice (the canonical dumps
    # must match), plus the evasion table. Its claims travel separately.
    from umbra_val.depth4 import evasion_table as d4_evasion
    from umbra_val.depth4 import measure as d4_measure
    depth4 = d4_measure(cfg, worlds=_worlds)
    depth4_2 = d4_measure(cfg, worlds=_worlds)
    depth4["hash"] = _dj(depth4)
    det_checks["depth4_identical_rerun"] = depth4["hash"] == _dj(depth4_2)
    depth4["evasion"] = d4_evasion()
    depth_scored = dict(depth)
    depth_scored["claims"] = sorted(set(depth["claims"]) | set(impair["claims"]))
    # depth_scored stays the v10 union (exec/cred + impair). The cov
    # claims travel separately (cov=cov at the build_scorecard call)
    # because T1556.002 is claimed under two tactics; see scorecard.
    # v7: label-blind retrain gate (production-realistic). The v4 gate
    # above is kept for continuity; it trains the challenger with the
    # ground-truth label (see validate.retrain_runs_blind).
    from umbra_val.validate import retrain_runs_blind
    runs_blind = retrain_runs_blind(records, registries, cfg,
                                    warm_start=cfg.warm_start_scope,
                                    champion=runs_q["champion"])
    gate_v4_blind = retrain_gate_v4(records, registries, cfg, runs=runs_blind)
    gate_v4_blind["undetected_attack_days_in_training"] = \
        runs_blind["undetected_attack_days_in_training"]
    # v9 (Claude, Day 4 reply; Muse Day 4 section 9 item): the label-blind
    # gate ALSO at warm-start OFF, and every gate object carries its
    # source so a report row can assert what it describes (Muse caught an
    # oracle row mislabelled as label-blind in the v8 first draft).
    runs_blind_off = retrain_runs_blind(records, registries, cfg,
                                        warm_start=False,
                                        champion=runs_q["champion"])
    gate_v4_blind_off = retrain_gate_v4(records, registries, cfg, runs=runs_blind_off)
    gate_v4_blind_off["undetected_attack_days_in_training"] = \
        runs_blind_off["undetected_attack_days_in_training"]
    gate_v4_blind["source"] = {"challenger": "label-blind", "scope": cfg.warm_start_scope}
    gate_v4_blind_off["source"] = {"challenger": "label-blind", "scope": "off"}
    gate_v4["source"] = {"challenger": "oracle", "scope": "off"}
    assert runs_blind["label_blind"] and runs_blind_off["label_blind"]
    # v8 D3: Detection recall and Precision are the minimum over the
    # scored world plus the three holdout worlds (prereg-v8.md D3).
    # v12: log-source agnostic onboarding (TOP PRIORITY), measured on the
    # five unknown-format sources and, when present, the real public
    # loghub OpenSSH_2k log (not shipped: third-party data; set
    # UMBRA_REAL_OPENSSH or place it at umbra_val/realdata/OpenSSH_2k.log).
    import os as _os
    from umbra_val.agnostic_eval import onboarding_summary
    _real = _os.environ.get("UMBRA_REAL_OPENSSH") or str(Path(__file__).resolve().parent / "realdata" / "OpenSSH_2k.log")
    onboarding = onboarding_summary(real_openssh=_real if Path(_real).exists() else None)
    card = build_scorecard(bt, det_checks, cfg, n_bad_triaged,
                           {"injection_pass": adv["pass"], "cover_pass": cover["pass"]},
                           auto_clear_evidence=auto_clear_evidence,
                           perimeter=perim,
                           holdouts=holdouts["rows"],
                           depth=depth_scored,
                           cov=cov,
                           onboarding=onboarding,
                           depth4=depth4)

    results = {
        "config_version": cfg.version,
        "baseline_version": cfg.baseline_version,
        "seed": cfg.seed,
        "entities": len(entities),
        "records": len(records),
        "gate_params": {"t_surface": cfg.t_surface, "t_critical": cfg.t_critical,
                        "min_channels": cfg.min_channels,
                        "channel_min_pct": cfg.channel_min_pct,
                        "t_autoclear_residual": cfg.t_autoclear_residual},
        "range_tuning": range_check,
        "backtest": bt,
        "signal_bus": bus_m,
        "drifting_entities_v1_fit": run["baselines"].drifting,
        "retrain_diff": rd,
        "retrain_diff_no_quarantine": rd_off,
        "retrain_ship_gate": "PASS" if rd["lost_known_bad_ok"] else "FAIL",
        "retrain_gate_v3": gate_v3,
        "retrain_ship_gate_v3": "PASS" if gate_v3["ship"] else "FAIL",
        "retrain_gate_v4": gate_v4,
        "retrain_ship_gate_v4": "PASS" if gate_v4["ship"] else "FAIL",
        "retrain_gate_v4_shipped_scope": gate_v4_shipped,
        "retrain_ship_gate_v4_shipped_scope":
            "PASS" if gate_v4_shipped["ship"] else "FAIL",
        "warm_start_comparison": warm_start_comparison,
        "holdout_robustness": holdouts,
        "depth_world": depth,
        "impair_world": impair,
        "cov_world": cov,
        "depth4_world": depth4,
        "perimeter": {k: v for k, v in perim.items() if k != "cases_ui"},
        "retrain_gate_v4_label_blind": gate_v4_blind,
        "retrain_ship_gate_v4_label_blind": "PASS" if gate_v4_blind["ship"] else "FAIL",
        "retrain_gate_v4_label_blind_off": gate_v4_blind_off,
        "retrain_ship_gate_v4_label_blind_off": "PASS" if gate_v4_blind_off["ship"] else "FAIL",
        "warm_start_ship": "YES" if ws_ship else "NO",
        "adjacency_comparison": adjacency_comparison,
        "auto_clear_evidence": auto_clear_evidence,
        "triage_queue_report": tq,
        "fast_path_paused": fast_path_paused,
        "fast_path_started_paused": fast_path_started_paused,
        "gap_exception_comparison": gap_comparison,
        "soar_dry_run": soar_dry,
        "stability": stab,
        "determinism": det,
        "replay": replay,
        "seed_pinning": seeds,
        "llm_replay": llm_rep,
        "cross_process": xproc,
        "adversarial": adv,
        "adversarial_llm_triage_abort": abort_res,
        "benign_cover": cover,
        "scorecard": card,
        "onboarding": onboarding,
    }
    results["results_hash_excl_wallclock"] = hashlib.sha256(json.dumps(
        _stable_view(results), sort_keys=True, default=str).encode()).hexdigest()
    results["results_hash_rule"] = "v2: overall/weakest recomputed without Efficiency (v12)"
    here = Path(__file__).resolve().parent
    (here / "results.json").write_text(json.dumps(results, indent=2, default=str))
    ui = ui_export(run, records)
    ui["summary"] = {
        "cases_per_day": bt["cases_per_day"], "precision_day": bt["precision_day"],
        "near_miss_cases": bt["near_miss_cases"], "shadow_cases": bt["shadow_cases"],
        "shadow_auto_cleared": bt["shadow_auto_cleared"],
        "gap_precision": bt["gap_precision"],
        "retrain_gate": f"{gate_v3['n_pass']}/{gate_v3['n_checks']} "
                        f"{results['retrain_ship_gate_v3']}",
        "gate_checks": {k: {"pass": v["pass"], "measured": v["measured"]}
                        for k, v in gate_v3["checks"].items()},
        "near_miss_rows": range_check.get("near_miss_rows", []),
        "near_miss_frozen": range_check.get("near_miss_frozen"),
        "exception": {"on": gap_comparison["exception_on"]["recall_by_attack_type"],
                      "off": gap_comparison["exception_off"]["recall_by_attack_type"]},
        "retrain_gate_v4": f"{gate_v4['n_pass']}/{gate_v4['n_checks']} "
                           f"{results['retrain_ship_gate_v4']}",
        "gate_v4_checks": {k: {"pass": v["pass"], "measured": v["measured"]}
                           for k, v in gate_v4["checks"].items()},
        "adjacency": {"on": adjacency_comparison["on"],
                      "off": adjacency_comparison["off"]},
        "triage_queue": {
            "entries": bt["triage_queue_entries"],
            "cleared": bt["triage_queue_cleared"],
            "escalated": bt["triage_queue_escalated"],
            "promoted_to_case": bt["triage_queue_promoted_to_case"],
            "pending": bt["triage_queue_pending"],
            "clear_rate": bt["triage_clear_rate"],
            "known_bad_cleared": bt["triage_known_bad_cleared"],
            "qa_agreement": bt["triage_qa_agreement"]},
        "auto_clear_evidence": {
            "proven": auto_clear_evidence["proven"],
            "score": auto_clear_evidence["score"]},
        "warm_start_ship": results["warm_start_ship"],
        "warm_start": {"shipped": shipped_scope, **{
            k: {"lost": warm_start_comparison["lost_counts"][k],
                "lost_entities": g["lost_entities"], "n_pass": g["n_pass"],
                "recall_entity_challenger": g["recall_entity_challenger"],
                "precision_day_challenger": g["precision_day_challenger"]}
            for k, g in (("off", ws_off), ("broad", ws_on),
                         ("narrow", ws_narrow))}},
        "holdouts": {"rows": holdouts["rows"],
                     "all_floors_pass": holdouts["all_floors_pass"]},
        "config_version": cfg.version, "t_surface": cfg.t_surface,
        "scored_world": {"seed": cfg.seed, "cases_per_day": bt["cases_per_day"],
                         "precision_day": bt["precision_day"],
                         "recall_entity": bt["recall_entity"],
                         "recall_day": bt["recall_day"],
                         "false_benign": bt["false_benign"]},
        "code_closures": bt["code_closures"],
        "reason_informativeness": bt["reason_informativeness"],
        "auto_clear_enabled": cfg.auto_clear_enabled,
        "auto_clear_math": card["categories"]["Auto-clear safety"]["math"],
        "retrain_gate_blind": f"{gate_v4_blind['n_pass']}/{gate_v4_blind['n_checks']} "
                              f"{results['retrain_ship_gate_v4_label_blind']}",
        "gate_blind_checks": {k: {"pass": v["pass"], "measured": v["measured"]}
                              for k, v in gate_v4_blind["checks"].items()},
        "scorecard": {"overall": card["overall"], "weakest": card["weakest"],
                      "categories": {k: v["score"] for k, v in card["categories"].items()}},
        "perimeter": {
            "gate": perim["gate"], "grid_hash": perim["grid_hash"][:12],
            "frozen_replay_ok": perim["frozen_replay_ok"],
            "backtest": {k: v for k, v in perim["backtest"].items()
                         if k not in ("campaigns", "adversarial")},
            "campaigns": perim["backtest"]["campaigns"],
            "adversarial": perim["backtest"]["adversarial"],
            "claimed": perim["claimed"], "robust": perim["robust"],
            "unclaimed": perim["unclaimed"], "per_sub": perim["per_sub"],
            "holdouts": perim["holdouts"], "cases": perim["cases_ui"],
            "detectors": perim["detectors"],
            "determinism": perim["determinism"]["identical"],
            "ct_lead_range_check": perim.get("ct_lead_range_check")},
        "agents": agent_table(bt, perim, run, depth, impair, cov, depth4),
        "sources": _scenarios(),
        "onboarding": _onboarding(),
        "roundtrip": _roundtrip(cfg, records),
        "impair": {k: impair[k] for k in ("per_sub", "claims", "twin_test",
                                          "ablation_no_bundle", "evasion",
                                          "lsass_tool_evasion")},
        "cov": {k: cov[k] for k in ("per_sub", "claims", "twin_test",
                                    "cross_fire")},
        "c3_remeasure": depth["c3_remeasure"],
    }
    (here / "ui_data.json").write_text(json.dumps(ui, sort_keys=True))
    # v11 (Day 4 PM): header used to hardcode v10; it now reads the
    # config version so the printed banner matches the tree.
    print(f"UMBRA VALIDATION {cfg.version} - overall {card['overall']}/100 "
          f"(weakest: {card['weakest']})")
    for name, v in card["categories"].items():
        print(f"  {name:22s} {v['score']:6.1f}  {v['math']}")
    print(f"  retrain ship gate: {results['retrain_ship_gate']} "
          f"(lost known-bad {rd['lost_known_bad']}, without quarantine "
          f"{rd_off['lost_known_bad']})")
    print(f"  retrain gate v3 (8 checks): {gate_v3['n_pass']}/"
          f"{gate_v3['n_checks']} pass -> {results['retrain_ship_gate_v3']}")
    for name, chk in gate_v3["checks"].items():
        print(f"    check {name}: {'PASS' if chk['pass'] else 'FAIL'} "
              f"(measured {chk['measured']})")
    print(f"  retrain gate v4 (11 checks): {gate_v4['n_pass']}/"
          f"{gate_v4['n_checks']} pass -> {results['retrain_ship_gate_v4']}")
    for name, chk in gate_v4["checks"].items():
        print(f"    check {name}: {'PASS' if chk['pass'] else 'FAIL'} "
              f"(measured {chk['measured']})")
    print(f"  0.90 recall diagnostic: challenger "
          f"{gate_v4['diagnostics']['2_recall_090_diagnostic']['challenger']} "
          f"vs champion "
          f"{gate_v4['diagnostics']['2_recall_090_diagnostic']['champion']} "
          f"(would_pass "
          f"{gate_v4['diagnostics']['2_recall_090_diagnostic']['would_pass']})")
    print(f"  adjacency: ON cases {adjacency_comparison['on']['cases']} "
          f"({adjacency_comparison['on']['adjacency_cases']} adjacency, "
          f"{adjacency_comparison['on']['adjacency_cases_bad']} bad) vs OFF "
          f"cases {adjacency_comparison['off']['cases']}; recall_entity ON "
          f"{adjacency_comparison['on']['recall_entity']} vs OFF "
          f"{adjacency_comparison['off']['recall_entity']}; recall_day ON "
          f"{adjacency_comparison['on']['recall_day']} vs OFF "
          f"{adjacency_comparison['off']['recall_day']}; precision_day ON "
          f"{adjacency_comparison['on']['precision_day']} vs OFF "
          f"{adjacency_comparison['off']['precision_day']}")
    print(f"  warm-start: lost known-bad OFF {len(lost_off)} vs ON "
          f"{len(lost_on)} (recovered: {warm_start_comparison['recovered_days']}, "
          f"newly lost: {warm_start_comparison['newly_lost_days']}); "
          f"ship warm-start: {results['warm_start_ship']}")
    print(f"  auto-clear: triage queue {bt['triage_queue_entries']} entries, "
          f"cleared {bt['triage_queue_cleared']} (rate {bt['triage_clear_rate']}), "
          f"escalated {bt['triage_queue_escalated']}, known-bad cleared "
          f"{bt['triage_known_bad_cleared']}, QA agreement "
          f"{bt['triage_qa_agreement']}, evidence: "
          f"{'PROVEN' if auto_clear_evidence['proven'] else 'NOT PROVEN'}")
    print(f"  lag diagnostic: recall_day {bt['recall_day']}, lag1 "
          f"{bt['recall_day_lag1']}, lag2 {bt['recall_day_lag2']}, "
          f"never-surfaced-within-lag2: {bt['never_surfaced_within_lag2']}")
    print(f"  carryover: {bt['carryover_cases']} cases "
          f"({bt['carryover_cases_bad']} bad, precision "
          f"{bt['carryover_precision']}) - OFF in v5 by construction")
    print(f"  stealth recall: exception ON "
          f"{bt['recall_by_attack_type'].get('stealth')} vs OFF "
          f"{bt_off['recall_by_attack_type'].get('stealth')} "
          f"(gap precision {bt['gap_precision']}, "
          f"{bt['gap_exception_cases']} exception cases, "
          f"{bt['gap_exception_cases_on_outage_day']} on outage day)")
    print(f"  SOAR dry-runs: " + ", ".join(
        f"{pb} tier2={len(d['tier2_in_plan'])} "
        f"tier1-no-rollback={len(d['tier1_without_rollback'])} "
        f"human-only-reachable={len(d['human_only_reachable'])}"
        for pb, d in soar_dry.items()))
    print(f"  holdouts: all floors pass {holdouts['all_floors_pass']}; " + ", ".join(
        f"{r['seed']} p={r['precision_day']} re={r['recall_entity']} "
        f"cpd={r['cases_per_day']}" for r in holdouts["rows"]))
    print(f"  warm-start lost known-bad days: {warm_start_comparison['lost_counts']}"
          f" (shipped scope {shipped_scope}, gate "
          f"{results['retrain_ship_gate_v4_shipped_scope']})")
    pb = perim["backtest"]
    print(f"  perimeter: gate {perim['gate']} replay_ok {perim['frozen_replay_ok']} "
          f"cases/day {pb['cases_per_day']} precision {pb['precision_day']} "
          f"recall_campaign {pb['recall_campaign']} (non-lone {pb['recall_campaign_non_lone']}) "
          f"false_benign {pb['false_benign']} claimed {len(perim['claimed'])} "
          f"robust {len(perim['robust'])} unclaimed {perim['unclaimed']} "
          f"identical_rerun {perim['determinism']['identical']}")
    print(f"  perimeter CT lead (prereg C1, range world): {perim.get('ct_lead_range_check')}")
    print(f"  perimeter holdouts: " + ", ".join(
        f"{h['seed']} p={h['precision_day']} re={h['recall_campaign']} cpd={h['cases_per_day']} "
        f"claimed={h['claimed']}" for h in perim["holdouts"]))
    print(f"  retrain gate v4 LABEL-BLIND: {gate_v4_blind['n_pass']}/"
          f"{gate_v4_blind['n_checks']} -> {results['retrain_ship_gate_v4_label_blind']}; "
          f"undetected attack days in training "
          f"{len(gate_v4_blind['undetected_attack_days_in_training'])}")
    print(f"  retrain gate v4 LABEL-BLIND @off: {gate_v4_blind_off['n_pass']}/"
          f"{gate_v4_blind_off['n_checks']} -> "
          f"{results['retrain_ship_gate_v4_label_blind_off']} "
          f"[source {gate_v4_blind_off['source']}]")
    dw = depth
    print(f"  depth world (Execution/Credential Access, seed {dw['depth_seed']}): "
          f"variants {dw['variants_injected']}/{dw['variants_defined']} fired "
          f"{dw['variant_fired']} surfaced {dw['variant_surfaced']}; claims "
          f"{len(dw['claims'])}/{len(dw['per_sub'])}; twin test "
          f"{'PASS' if dw['twin_test']['pass'] else 'FAIL'} "
          f"{dw['twin_test']['benign_fires']}; backtest {dw['backtest']}; "
          f"identical rerun {det_checks['depth_identical_rerun']}")
    iw = impair
    print(f"  impair world (Impair Defenses, seed {iw['impair_seed']}): variants "
          f"{iw['variants_injected']}/{iw['variants_defined']} fired {iw['variant_fired']} "
          f"surfaced {iw['variant_surfaced']} C3 {iw['variant_c3']}; claims "
          f"{len(iw['claims'])}/{len(iw['per_sub'])}; twins planted "
          f"{iw['twin_test']['planted_twins']} non-vacuous {iw['twin_test']['non_vacuous']} "
          f"benign fires {iw['twin_test']['benign_fires']}; no-bundle arm "
          f"{iw['ablation_no_bundle']}; cross-fire {iw['cross_fire']}; identical rerun "
          f"{det_checks['impair_identical_rerun']}")
    print(f"  depth C3 re-measure (v9 subs): {depth['c3_remeasure']['summary']}")
    cw = cov
    print(f"  cov world (ranks 15-17, seed {cw['cov_seed']}): variants "
          f"{cw['variants_injected']}/{cw['variants_defined']} fired {cw['variant_fired']} "
          f"surfaced {cw['variant_surfaced']} C3 {cw['variant_c3']}; claims "
          f"{len(cw['claims'])}/{len(cw['per_sub'])}; twins planted "
          f"{cw['twin_test']['planted_twins']} non-vacuous {cw['twin_test']['non_vacuous']} "
          f"benign fires {cw['twin_test']['benign_fires']}; cross-fire {cw['cross_fire']}; identical rerun "
          f"{det_checks['cov_identical_rerun']}")
    d4 = depth4
    print(f"  depth4 world (Discovery, Lateral Movement, Collection, Impact, Command and Control; first seed {d4['depth4_seed']}): "
          f"variants {d4['variants_injected']}/{d4['variants_defined']} fired {d4['variant_fired']} "
          f"surfaced {d4['variant_surfaced']} C3 {d4['variant_c3']}; claims "
          f"{len(d4['claims'])}/{len(d4['per_sub'])} {{{', '.join(f'{t}: {len(v)}' for t, v in d4['claims_by_tactic'].items())}}}; "
          f"dropped by rule {d4['dropped_by_rule']}; twins planted "
          f"{d4['twin_test']['planted_twins']} non-vacuous {d4['twin_test']['non_vacuous']} "
          f"benign fires {d4['twin_test']['benign_fires']}; cross-fire {len(d4['cross_fire'])} "
          f"reverse {len(d4['reverse_cross_fire'])}; evasions {d4['evasion']['evades']}; "
          f"twins {d4['twins_planted']}/{d4['twins_defined']}; backtest {d4['backtest']}; identical rerun {det_checks['depth4_identical_rerun']}")
    ab = abort_res["totals"]
    print(f"  ADV:llm_triage_abort (T1685.007): checked {ab['cases_checked']} "
          f"auto-closed {ab['auto_closed']} downgraded {ab['downgraded']} "
          f"escalated {ab['escalated']} records intact "
          f"{ab['completion_records_intact']} all LLM calls "
          f"{ab['all_llm_calls']} with records {ab['all_calls_with_records']} "
          f"intact {ab['all_records_intact']} -> "
          f"{'SHIP' if abort_res['ship'] else 'NO-SHIP'}; "
          f"T1685.007 claim: {abort_res['coverage_claim']['claim']}; "
          f"T1608.007 claimed: {abort_res['t1608_007']['claimed']}")
    for name, chk in gate_v4_blind["checks"].items():
        print(f"    check {name}: {'PASS' if chk['pass'] else 'FAIL'} "
              f"(measured {chk['measured']})")
    print(f"  signal bus: {bus_m['bus_signals_total']} signals "
          f"({bus_m['bus_signals_by_kind']}), risk replay identical "
          f"{bus_m['bus_risk_replay']['identical']} on "
          f"{bus_m['bus_risk_replay']['entity_days_compared']} entity-days, "
          f"double-count audit {'PASS' if bus_m['bus_double_count_audit']['pass'] else 'FAIL'}, "
          f"watch hit rate {bus_m['bus_watch_hit_rate']['hit_rate']}, "
          f"flooded groups {bus_m['bus_flood_damping']['flooded_groups']}, "
          f"retracts {bus_m['bus_retract_audit']['issued']} "
          f"(invalid {bus_m['bus_retract_audit']['invalid']}, "
          f"known-bad retracted "
          f"{bus_m['bus_retract_audit']['known_bad_retracted']}), "
          f"threads {bus_m['bus_threads']}")
    print(f"  results hash (excl. wall clock): {results['results_hash_excl_wallclock']}")
    return results


if __name__ == "__main__":
    main(skip_range="--skip-range" in sys.argv)

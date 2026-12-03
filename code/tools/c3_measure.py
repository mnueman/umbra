"""P-C3 full C3 coverage re-measure (Umbra Day 4 PM, workstream W-C3).

Base: v10-pristine tree, V10 SURFACING RULE (R7 did NOT ship in this run).
No tree code is changed by this script: it is measurement only.

C3 rule (prereg-v11.md P-C3): a (tactic, sub-technique) pair is CLAIMED
only if, on the variant day, the surfaced case lists the NEW detector for
that sub among its reasons. Operationalised exactly as impair.measure
does it (the v10 R2 precedent): for a variant day (u, d), a case for u
opens on day d, d+1 or d+2 (lag <= 2), and some finding in that case's
window + day findings has detector_id == the sub's detector AND
sub_technique == sub AND tactic == the pair's tactic. Legacy subs
(T1053.005, T1547.001, T1548.002) have no sub_technique finding, so the
match is detector_id in the legacy set (same as coverage_measured) plus
the tactic. T1078.002 has no detector emitting the sub at all, so it
cannot pass C3.

Worlds: scored (seed 20261130) for the 155 endpoint pairs, the depth
world (seed + 5300) for the 19 v9 Execution / Credential Access subs,
the impair world (seed + 5400, bundle ON, the shipped configuration)
for the 12 Impair Defenses subs, and the perimeter world
(seed + 4300) for the 32 perimeter subs (whose claim rule,
recalled_with_sub, already requires the case window to carry a finding
for the sub; re-run here to verify the claim set and the detector behind
each sub finding).
"""

from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from umbra_val.config import DEFAULT, TACTICS
from umbra_val.coverage_maps import API_MAP, PERSIST_MAP
from umbra_val.exec_cred import DEPTH_SEED_OFFSET  # noqa: F401  (doc ref)
from umbra_val.generate import COV_SUBS, generate

VENV_PY = sys.executable


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def case_window_findings(case):
    return list(case.window) + list(case.findings)


def variant_attack_map():
    """Same mapping as validate.coverage_measured."""
    variant_attack = {sub: ["cov_" + sub.replace(".", "_")] for sub in COV_SUBS}
    for sub in ("T1134.001", "T1134.002", "T1134.003"):
        variant_attack[sub] = ["cov_T1134_001", "cov_T1134_002", "cov_T1134_003"]
    variant_attack.update({
        "T1053.005": ["persist"], "T1547.001": ["persist"],
        "T1548.002": ["privesc"], "T1078.002": ["spray"],
    })
    return variant_attack


LEGACY_DETECTORS = {
    "T1053.005": {"rare_persist_artifact"},
    "T1547.001": {"rare_persist_artifact"},
    "T1548.002": {"rule_uac_bypass_binary", "vol_uac"},
}


def main() -> dict:
    t_start = time.time()
    cfg = DEFAULT
    log(f"cfg seed={cfg.seed} (v10 scored world; R7 NOT shipped, v10 surfacing rule)")

    # ------------------------------------------------------------------
    # 1. Scored world: generate + score + backtest (the surfacing rule).
    # ------------------------------------------------------------------
    log("scored world: generate ...")
    _ents, records, registries = generate(cfg)
    from umbra_val.validate import backtest, score_all

    log("scored world: score_all ...")
    run = score_all(records, registries, cfg)
    bt = backtest(run, records, cfg)
    log(f"scored backtest: cases={bt['cases']} recall_entity={bt['recall_entity']} "
        f"precision_day={bt['precision_day']} cases/day={bt['cases_per_day']}")
    v10 = json.load(open(Path(__file__).parent / "umbra_val" / "results.json"))
    v10bt = v10["backtest"]
    backtest_match = (
        bt["cases"] == v10bt["cases"]
        and bt["recall_entity"] == v10bt["recall_entity"]
        and bt["precision_day"] == v10bt["precision_day"])
    log(f"backtest matches v10 results.json: {backtest_match} "
        f"(v10 cases={v10bt['cases']} recall_entity={v10bt['recall_entity']} "
        f"precision_day={v10bt['precision_day']})")

    findings_by_key = run["findings_by_key"]
    case_at: dict = defaultdict(list)
    for c in run["cases"]:
        case_at[(c.user_id, c.day)].append(c)

    by_type: dict = defaultdict(list)
    for r in records:
        if r.known_bad and r.day >= cfg.train_days:
            by_type[r.attack_type].append((r.user_id, r.day))

    # ---------------------------------------------------------------
    # 2. Endpoint C3: the 97 unique subs of Stealth / Persistence /
    #    Privilege Escalation (145 pairs) plus the 10 singleton pairs.
    # ---------------------------------------------------------------
    tactics_by_sub: dict = defaultdict(list)
    for tactic, _, _, subs in TACTICS:
        for sub in subs:
            if "." in sub:
                tactics_by_sub[sub].append(tactic)
    three_tac_subs = sorted(
        s for s, ts in tactics_by_sub.items()
        if set(ts) <= {"Stealth", "Persistence", "Privilege Escalation"})
    log(f"three-tactic unique subs: {len(three_tac_subs)}")

    va = variant_attack_map()
    # Empirical detector set per sub: detector_ids of findings carrying
    # sub_technique == sub on that sub's own variant days.
    det_of_sub: dict = {}
    for sub in three_tac_subs:
        keys = [k for t in va.get(sub, []) for k in by_type.get(t, [])]
        dets = {f.detector_id for k in keys for f in findings_by_key.get(k, [])
                if f.sub_technique == sub}
        det_of_sub[sub] = dets
    multi_det = {s: sorted(d) for s, d in det_of_sub.items() if len(d) > 1}
    no_det = sorted(s for s, d in det_of_sub.items() if not d)
    log(f"subs with >1 emitting detector: {multi_det}")
    log(f"three-tactic subs with NO sub-emitting detector on variant days: {no_det}")

    def match(f, tactic, sub):
        if sub in LEGACY_DETECTORS:
            return f.detector_id in LEGACY_DETECTORS[sub] and f.tactic == tactic
        return (f.sub_technique == sub and f.detector_id in det_of_sub.get(sub, set())
                and f.tactic == tactic)

    per_pair: dict = {}
    per_sub: dict = {}
    for sub in three_tac_subs:
        keys = [k for t in va.get(sub, []) for k in by_type.get(t, [])]
        sub_row = {"tactics": tactics_by_sub[sub], "variant_days": len(keys),
                   "pairs": {}}
        for tactic in tactics_by_sub[sub]:
            fired = surfaced = c3 = c3_day = 0
            for (u, d) in keys:
                fl = findings_by_key.get((u, d), [])
                if any(match(f, tactic, sub) for f in fl):
                    fired += 1
                hit_cases = [c for k in range(3) for c in case_at.get((u, d + k), [])]
                if hit_cases:
                    surfaced += 1
                c3_hit = c3d_hit = False
                for c in hit_cases:
                    wf = case_window_findings(c)
                    if any(match(f, tactic, sub) for f in wf):
                        c3_hit = True
                    if any(match(f, tactic, sub) and f.day == d for f in wf):
                        c3d_hit = True
                c3 += int(c3_hit)
                c3_day += int(c3d_hit)
            claimed = c3 >= 1
            sub_row["pairs"][tactic] = {
                "variant_days": len(keys), "fired": fired, "surfaced": surfaced,
                "c3": c3, "c3_day_restricted": c3_day, "claimed": claimed}
        sub_row["detectors"] = sorted(det_of_sub[sub])
        per_sub[sub] = sub_row
        for tactic, row in sub_row["pairs"].items():
            per_pair[(tactic, sub)] = row

    # Cross-check against v10 coverage_measured (fired/surfaced per sub,
    # tactic-agnostic, same variant-day sets).
    cm = v10bt["coverage_measured"]["per_sub"]
    mism = []
    for sub, row in per_sub.items():
        keys = [k for t in va.get(sub, []) for k in by_type.get(t, [])]
        fired_any = sum(1 for k in keys
                        if any(f.sub_technique == sub
                               for f in findings_by_key.get(k, [])))
        # coverage_measured counts surfaced on the variant day ONLY (no lag).
        surf_any = sum(1 for k in keys if case_at.get(k))
        # legacy / spray special cases use different fired definitions in
        # coverage_measured; only compare the plain sub-finding subs.
        if sub in LEGACY_DETECTORS or sub == "T1078.002":
            continue
        if fired_any != cm[sub]["fired"] or surf_any != cm[sub]["surfaced"]:
            mism.append((sub, fired_any, cm[sub]["fired"], surf_any, cm[sub]["surfaced"]))
    log(f"coverage_measured cross-check mismatches (plain subs): {mism}")

    # ---------------------------------------------------------------
    # 3. Singleton endpoint pairs (10): variant days by attack type.
    #    DET is empty unless a detector emits the sub (only T1003.001).
    # ---------------------------------------------------------------
    SINGLETONS = {
        # sub: (variant attack types, detector set, note)
        "T1110.003": (["spray"], set(), "Initial Access; spray days"),
        "T1059.001": (["chain"], set(), "Execution; chain days"),
        "T1685.005": (["mimikatz-drop", "phant0m", "resize-flood",
                       "service-stop", "eventlogedit", "log-full"], set(),
                      "Impair Defenses; quiet log-silence days"),
        "T1003.001": (["lsass"], {"rule_lsass_tool"}, "Credential Access; lsass days"),
        "T1078.002": (["spray"], set(), "Stealth + Credential Access; spray days"),
        "T1087.002": (["chain2"], set(), "Discovery; chain2 days"),
        "T1021.001": (["rdp"], set(), "Lateral Movement; rdp days"),
        "T1560.001": (["collect"], set(), "Collection; collect days"),
        "T1071.001": ([], set(), "Command and Control; no attack type evidences it"),
        "T1048.003": (["exfil", "ramp", "slowramp"], set(),
                      "Exfiltration; exfil/ramp days"),
    }
    singleton_rows: dict = {}
    for sub, (atypes, dets, note) in SINGLETONS.items():
        keys = [k for t in atypes for k in by_type.get(t, [])]
        # Parent technique for the sensitivity check (technique-level
        # allowance): a finding whose technique is the sub's parent.
        parent_tech = sub.split(".")[0]
        for tactic in tactics_by_sub[sub]:
            fired = surfaced = c3 = c3_tech = 0
            for (u, d) in keys:
                fl = findings_by_key.get((u, d), [])
                if dets and any(f.detector_id in dets and f.sub_technique == sub
                                for f in fl):
                    fired += 1
                hit_cases = [c for k in range(3) for c in case_at.get((u, d + k), [])]
                if hit_cases:
                    surfaced += 1
                for c in hit_cases:
                    wf = case_window_findings(c)
                    if dets and any(f.detector_id in dets and f.sub_technique == sub
                                    and f.tactic == tactic for f in wf):
                        c3 += 1
                        break
                for c in hit_cases:
                    wf = case_window_findings(c)
                    if any(f.technique == parent_tech for f in wf):
                        c3_tech += 1
                        break
            row = {"tactic": tactic, "variant_days": len(keys), "fired": fired,
                   "surfaced": surfaced, "c3": c3,
                   "c3_technique_level_sensitivity": c3_tech,
                   "claimed": c3 >= 1, "note": note}
            singleton_rows[(tactic, sub)] = row
            per_pair[(tactic, sub)] = row
    log("singleton rows done")

    endpoint_c3_pairs = sorted(
        f"{t}:{s}" for (t, s), r in per_pair.items() if r["claimed"])
    endpoint_before = 155
    log(f"endpoint C3 pairs: {len(endpoint_c3_pairs)} / {endpoint_before}")

    # ---------------------------------------------------------------
    # 4. Depth world (v9 subs): C3 leg added to exec_cred.measure's rule.
    # ---------------------------------------------------------------
    from umbra_val.exec_cred import (
        CRED_SUBS, DEPTH_SUBS, EXEC_SUBS, TACTIC_OF_DEPTH, depth_world,
        twin_test, twin_worlds)
    log("depth world: generate + score_all ...")
    records_d, registries_d, injected_d, dcfg = depth_world(cfg)
    run_d = score_all(records_d, registries_d, dcfg)
    fbk_d = run_d["findings_by_key"]
    case_at_d: dict = defaultdict(list)
    for c in run_d["cases"]:
        case_at_d[(c.user_id, c.day)].append(c)
    det_of = {s: "rule_interp_exec" for s in EXEC_SUBS}
    det_of.update({s: "rule_cred_dump" for s in CRED_SUBS})
    depth_per_variant = []
    for (u, d, sub, vid, tag) in injected_d:
        fired = any(f.detector_id == det_of[sub] and f.sub_technique == sub
                    for f in fbk_d.get((u, d), []))
        surfaced = c3 = False
        for k in range(3):
            for c in case_at_d.get((u, d + k), []):
                surfaced = True
                if any(f.detector_id == det_of[sub] and f.sub_technique == sub
                       for f in case_window_findings(c)):
                    c3 = True
        depth_per_variant.append({"user": u, "day": d, "sub": sub, "variant": vid,
                                  "tag": tag, "fired": fired,
                                  "surfaced": surfaced, "c3": c3})
    twins_d = twin_test(twin_worlds(cfg) + [("depth", records_d)])
    depth_per_sub = {}
    for sub in DEPTH_SUBS:
        vs = [v for v in depth_per_variant if v["sub"] == sub]
        depth_per_sub[sub] = {
            "tactic": TACTIC_OF_DEPTH[sub], "variants": len(vs),
            "fired": sum(v["fired"] for v in vs),
            "surfaced": sum(v["surfaced"] for v in vs),
            "c3": sum(v["c3"] for v in vs),
            "claimed_c3": bool(sum(v["fired"] for v in vs) >= 1
                               and sum(v["c3"] for v in vs) >= 1
                               and twins_d["pass"])}
    depth_c3_claims = sorted(s for s, v in depth_per_sub.items() if v["claimed_c3"])
    log(f"depth C3: {len(depth_per_variant)} variants, "
        f"fired={sum(v['fired'] for v in depth_per_variant)}, "
        f"surfaced={sum(v['surfaced'] for v in depth_per_variant)}, "
        f"c3={sum(v['c3'] for v in depth_per_variant)}, "
        f"claims={len(depth_c3_claims)}, twins pass={twins_d['pass']}")
    log(f"depth C3 claims == v10 depth claims: "
        f"{depth_c3_claims == sorted(v10['depth_world']['claims'])}")

    # ---------------------------------------------------------------
    # 5. Impair world (bundle ON = shipped config; then no-bundle arm).
    # ---------------------------------------------------------------
    from umbra_val.impair import measure as impair_measure
    log("impair world bundle=ON: measure ...")
    imp = impair_measure(cfg, bundle=True)
    log(f"impair ON: fired={imp['variant_fired']} surfaced={imp['variant_surfaced']} "
        f"c3={imp['variant_c3']} claims={len(imp['claims'])}")
    log(f"impair ON claims == v10: {imp['claims'] == sorted(v10['impair_world']['claims'])}")
    log("impair world bundle=OFF (R2 ablation arm): measure ...")
    imp_nb = impair_measure(cfg, bundle=False)
    log(f"impair OFF: fired={imp_nb['variant_fired']} surfaced={imp_nb['variant_surfaced']} "
        f"c3={imp_nb['variant_c3']} claims={len(imp_nb['claims'])} "
        f"claims={imp_nb['claims']}")

    # ---------------------------------------------------------------
    # 6. Perimeter world (scored seed): re-run, verify claims + detector.
    # ---------------------------------------------------------------
    from umbra_val.perimeter import (
        PERIM_SEED_OFFSET, coverage, run_world, tactic_of)
    # NOTE: run_world(seed) -> generate_perimeter(seed) adds
    # PERIM_SEED_OFFSET internally, so pass cfg.seed, not cfg.seed + offset.
    # Passing the offset twice runs a different world (caught 2026-12-02:
    # cases 89 vs v10 90, same 32 claims; corrected and re-run).
    log(f"perimeter world: run_world(cfg.seed={cfg.seed}) "
        f"(effective seed {cfg.seed + PERIM_SEED_OFFSET} inside generate_perimeter) ...")
    pw = run_world(cfg.seed)
    pbt = pw["backtest"]
    pcov = coverage(pbt)
    log(f"perimeter backtest: cases={pbt['cases']} recall_campaign={pbt['recall_campaign']} "
        f"precision_day={pbt['precision_day']}")
    log(f"perimeter claimed == v10: {pcov['claimed'] == sorted(v10['perimeter']['claimed'])} "
        f"(n={len(pcov['claimed'])})")
    # Detector behind each claimed sub's finding: for each claimed sub,
    # the detector_ids of the sub findings in the recalled cases' windows.
    perim_det: dict = {}
    for row in pbt["campaigns"]:
        if row["sub"] == "ADV" or row["sub"] not in pcov["claimed"]:
            continue
        dets = set()
        for c in pw["cases"]:
            # case hit this campaign if any window finding is a known-bad
            # day of this campaign; mirror backtest.bad_campaigns.
            win = c["findings"]
            hit = any(f[1] == row["sub"] for f in win)
            if hit:
                dets |= {f[0] for f in win if f[1] == row["sub"]}
        perim_det.setdefault(row["sub"], set()).update(dets)
    perim_det = {s: sorted(d) for s, d in sorted(perim_det.items())}
    log(f"perimeter claim detectors (sub -> detector ids): {perim_det}")

    # ---------------------------------------------------------------
    # 7. Assemble the C3 pair count and the Coverage score.
    # ---------------------------------------------------------------
    from umbra_val.scorecard import coverage_pairs, score_coverage

    v10_perim = sorted(v10["perimeter"]["claimed"])
    v10_depth = sorted(set(v10["depth_world"]["claims"])
                       | set(v10["impair_world"]["claims"]))
    before = coverage_pairs(v10_perim, v10_depth)
    perim_c3_pairs = {(tactic_of(s), s) for s in pcov["claimed"]}
    depth_c3_pairs = {(TACTIC_OF_DEPTH[s], s) for s in depth_c3_claims} | \
        {("Impair Defenses", s) for s in imp["claims"]}
    endpoint_c3_set = {(t, s) for (t, s), r in per_pair.items() if r["claimed"]}
    after_set = endpoint_c3_set | perim_c3_pairs | depth_c3_pairs
    per_tactic_before = before["per_tactic"]
    per_tactic_after = {t: sum(1 for tt, _ in after_set if tt == t)
                        for t, _, _, _ in TACTICS}
    live_after = ({t for t, _, techs, _ in TACTICS if techs}
                  | {t for t, _ in perim_c3_pairs} | {t for t, _ in depth_c3_pairs})
    pairs_after = len(after_set)
    coverage_after = round(100.0 * 0.5 * (len(live_after) / 15 + pairs_after / 618), 1)
    log(f"C3 pairs: endpoint {len(endpoint_c3_set)} + perimeter "
        f"{len(perim_c3_pairs - endpoint_c3_set)} + depth "
        f"{len(depth_c3_pairs - endpoint_c3_set - perim_c3_pairs)} = {pairs_after}")
    log(f"live agents after C3: {len(live_after)}/15 {sorted(live_after)}")
    log(f"Coverage after C3: {coverage_after} "
        f"(50/50 blend: {len(live_after)}/15 + {pairs_after}/618)")

    out = {
        "base": "v10-pristine, hash 43510156..., V10 SURFACING RULE (R7 did not ship)",
        "seed": cfg.seed,
        "scored_backtest": {k: bt[k] for k in (
            "cases", "cases_per_day", "precision_day", "recall_entity",
            "recall_day", "false_benign")},
        "scored_backtest_matches_v10_results_json": backtest_match,
        "endpoint_per_sub": per_sub,
        "endpoint_per_pair": {f"{t}:{s}": r for (t, s), r in per_pair.items()},
        "endpoint_singletons": {f"{t}:{s}": r for (t, s), r in singleton_rows.items()},
        "endpoint_c3_pairs": sorted(f"{t}:{s}" for t, s in endpoint_c3_set),
        "endpoint_c3_count": len(endpoint_c3_set),
        "multi_detector_subs": multi_det,
        "no_detector_three_tactic_subs": no_det,
        "coverage_measured_cross_check_mismatches": mism,
        "depth_per_variant": depth_per_variant,
        "depth_per_sub": depth_per_sub,
        "depth_c3_claims": depth_c3_claims,
        "depth_twin_test": twins_d,
        "impair_bundle_on": {
            "variant_fired": imp["variant_fired"],
            "variant_surfaced": imp["variant_surfaced"],
            "variant_c3": imp["variant_c3"],
            "claims": imp["claims"],
            "claim_rule": imp["claim_rule"],
            "twin_pass": imp["twin_test"]["pass"]},
        "impair_bundle_off": {
            "variant_fired": imp_nb["variant_fired"],
            "variant_surfaced": imp_nb["variant_surfaced"],
            "variant_c3": imp_nb["variant_c3"],
            "claims": imp_nb["claims"]},
        "perimeter": {
            "backtest": {k: pbt[k] for k in (
                "cases", "cases_per_day", "precision_day", "recall_campaign",
                "false_benign")},
            "claimed": pcov["claimed"],
            "claimed_equals_v10": pcov["claimed"] == sorted(v10["perimeter"]["claimed"]),
            "claim_detectors": perim_det,
            "robust": pcov["robust"],
            "unclaimed": pcov["unclaimed"]},
        "pairs_before": before["pairs"],
        "pairs_after": pairs_after,
        "per_tactic_before": per_tactic_before,
        "per_tactic_after": per_tactic_after,
        "live_after": sorted(live_after),
        "coverage_score_after": coverage_after,
        "coverage_formula": ("100 * 0.5 * (live/15 + pairs/618); "
                             "live from registered techniques plus C3 "
                             "perimeter/depth tactics, pairs = union of C3 "
                             "endpoint + perimeter + depth (tactic, sub) pairs"),
        "elapsed_s": round(time.time() - t_start, 1),
    }
    out_path = Path(__file__).parent / "C3_RESULTS.json"
    out_path.write_text(json.dumps(out, indent=2, sort_keys=True))
    log(f"wrote {out_path} elapsed={out['elapsed_s']}s")
    return out


if __name__ == "__main__":
    main()

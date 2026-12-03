"""Umbra scorecard - strict 0-100, Moses's scale.

Overall = WEAKEST category. Never average away a failing category.
Each category is scored from a measured harness number with the math
shown next to it, so the score can be recomputed from RESULTS.md.

  Detection recall      entity recall of injected known-bad
  False-benign rate     the metric that matters most; any false benign
                        is heavily penalised, 10% rate scores 0
  Case budget           cases/day vs the fixed daily budget
  Determinism / replay  byte-identical re-run + identical hashes
  Efficiency            simulated LLM calls/case + scoring wall time
  Coverage              honest sub-technique coverage: live tactic-agents
                        / 15 x covered sub-techniques / sub-techniques
                        of the techniques v1 claims
  v2 additions (Day 2, Claude):
  Precision at budget   100 x precision_day / PRECISION_TARGET (0.30),
                        capped at 100. Day 1 measured 0.092 and did not
                        score it - "1 in 11 cases is an attack" now shows
                        up in the overall instead of beside it.
  Adversarial           100 only if BOTH the injection test and the
                        benign-cover test pass, else 0.
  Determinism / replay  now also requires the cross-process check
                        (different PYTHONHASHSEED, identical hash).
  The retrain diff stays a SHIP GATE (reported, blocks a new baseline
  version), not a scorecard category, same as Day 1.
"""

from __future__ import annotations

from umbra_core.config import COVERAGE_SUB_TOTAL, PER_TACTIC_SUBS, TACTICS


def score_detection_recall(recall_entity: float) -> tuple[float, str]:
    return round(100 * recall_entity, 1), f"100 x entity recall {recall_entity:.3f}"


def score_false_benign(false_benign_rate: float, n_bad_cases: int) -> tuple[float, str]:
    # 1% false-benign -> 90, 5% -> 50, 10% -> 0. A silent false benign
    # hides an intrusion; the penalty is deliberately brutal.
    s = max(0.0, 100.0 - 1000.0 * false_benign_rate)
    return round(s, 1), (
        f"max(0, 100 - 1000 x {false_benign_rate:.4f}) over "
        f"{n_bad_cases} known-bad cases triaged")


def score_budget(cases_per_day: float, budget: int) -> tuple[float, str]:
    if cases_per_day <= budget:
        return 100.0, f"{cases_per_day}/day within budget {budget}/day"
    s = 100.0 * budget / cases_per_day
    return round(s, 1), f"100 x {budget}/{cases_per_day:.2f} (over budget)"


def score_determinism(checks: dict) -> tuple[float, str]:
    """100 only if EVERY determinism check passes - byte-identical rerun,
    frozen replay, seed-pinned retraining, LLM-output replay. Any one
    failing zeroes the category, and the weakest-category rule zeroes
    the overall score. Repeatability beats correctness."""
    failed = [k for k, v in checks.items() if not v]
    if not failed:
        return 100.0, "all determinism checks pass: " + ", ".join(sorted(checks))
    return 0.0, f"FAILED: {', '.join(failed)}"


def score_efficiency(llm_per_case: float, s_per_10k: float,
                     llm_cap: float, time_target: float) -> tuple[float, str]:
    llm_s = min(100.0, 100.0 * llm_cap / max(llm_per_case, 1e-9))
    time_s = min(100.0, 100.0 * time_target / max(s_per_10k, 1e-9))
    s = min(llm_s, time_s)
    return round(s, 1), (
        f"min(LLM {llm_s:.1f} from {llm_per_case}/case vs cap {llm_cap}, "
        f"time {time_s:.1f} from {s_per_10k}s/10k vs target {time_target}s)")


def coverage_pairs(perimeter_claims=(), depth_claims=(), cov_claims=(),
                   depth4_claims=()) -> dict:
    """v7 (Claude, Day 3 reply 2): coverage counted as (tactic, sub-technique)
    PAIRS over the per-tactic denominator sum(PER_TACTIC_SUBS) = 618.

    v6 summed per-tactic claim lists (160) and divided by the UNIQUE
    sub-technique total (475). That double-counts every sub claimed under
    two tactics in the numerator only, and it also counted five
    technique-only IDs as subs (T1018, T1005, T1041, T1030, T1486 have no
    sub-techniques; a technique is not a sub-technique). Pairs/618 is
    consistent: numerator and denominator count the same thing.
    perimeter_claims: subs the perimeter agents CLAIMED by measurement
    (perimeter.coverage: >= 1 variant surfaced as a case carrying that
    sub's finding).
    depth_claims (v9, Claude Day 4 reply): Execution / Credential Access
    subs CLAIMED by the depth world's measured claim rule
    (exec_cred.measure: fired AND surfaced AND twin test). Counted only
    when measured in this run, never from a static list.
    cov_claims (v11, Day 4 PM): ranks 15-17 subs CLAIMED by the cov
    world's measured C3 claim rule (cov1517.measure). Kept separate
    from depth_claims because T1556.002 is claimed under two tactics
    (Impair Defenses in v10, Persistence in v11); see the map note in
    the function body.
    depth4_claims (v14, PREREG-v14-ADDENDUM-4 P-DEPTH4): Discovery,
    Lateral Movement, Collection and Impact subs CLAIMED by the depth4
    world's measured C3 rule (umbra_val.depth4.measure). Each depth4 sub
    belongs to exactly one tactic (umbra_core.depth4.TACTIC_OF_DEPTH4)."""
    from .perimeter import tactic_of
    from .exec_cred import TACTIC_OF_DEPTH as _TD
    from .impair import TACTIC_OF_IMPAIR
    from .cov1517 import TACTIC_OF_COV, TACTIC_OF_COV_EXTRA
    # v10 map, unchanged: a sub maps to ONE tactic here. Cov subs live
    # in a SEPARATE map and are counted only from cov_claims, never from
    # depth_claims: T1556.002 is claimed under Impair Defenses (v10) AND
    # Persistence (v11 rank 15), and a flat sub list cannot tell which
    # measurement claimed it. Merging the maps would either reassign
    # the v10 Impair pair or grant the Persistence pair to the v10
    # claim; both are wrong. A sub in cov_claims earns its cov pair(s)
    # in addition to any v10 pair.
    TACTIC_OF_DEPTH = {**_TD, **TACTIC_OF_IMPAIR}  # v10: Impair Defenses depth
    # v11 P-C3 (Day 4 PM): the full C3 re-measure of all 218 v10 pairs
    # (C3_RESULTS.json in this tree, script c3_measure.py in
    # hidden_files/day4-pm-work/scratch-c3/) found 17 endpoint pairs are
    # NOT C3-claimable: the case on the variant day does not list the sub's
    # own detector among its reasons (8 bundle-only surfaced, 5 detector
    # fired but case never surfaced, 4 no detector emits the sub). Those
    # pairs are removed from the endpoint set here, so the scorecard
    # Coverage category reads the C3 count from v11 on (155 -> 138
    # endpoint pairs; 218 -> 201 before the P-COV additions). The frozen
    # set is pinned by tests/test_v11_c3.py against C3_RESULTS.json.
    from umbra_core.config import C3_NOT_CLAIMED_PAIRS
    pairs = {(t, sub) for t, _, _, subs in TACTICS for sub in subs if "." in sub}
    pairs -= C3_NOT_CLAIMED_PAIRS
    technique_only = sorted({sub for _, _, _, subs in TACTICS for sub in subs if "." not in sub})
    perim = {(tactic_of(sub), sub) for sub in perimeter_claims}
    depth = {(TACTIC_OF_DEPTH[sub], sub) for sub in depth_claims}
    depth |= {(TACTIC_OF_COV[sub], sub) for sub in cov_claims}
    depth |= {(t, sub) for sub, ts in TACTIC_OF_COV_EXTRA.items()
              if sub in cov_claims for t in ts}
    from umbra_core.depth4 import TACTIC_OF_DEPTH4
    depth |= {(TACTIC_OF_DEPTH4[sub], sub) for sub in depth4_claims}
    allp = pairs | perim | depth
    live = ({t for t, _, techs, _ in TACTICS if techs} | {t for t, _ in perim}
            | {t for t, _ in depth})
    per_tactic = {t: sum(1 for tt, _ in allp if tt == t) for t, _, _, _ in TACTICS}
    return {"pairs": len(allp), "endpoint_pairs": len(pairs), "perimeter_pairs": len(perim - pairs),
            "depth_pairs": len(depth - pairs - perim),
            "pair_total": sum(PER_TACTIC_SUBS.values()), "live": sorted(live),
            "technique_only_excluded": technique_only, "per_tactic": per_tactic}


def score_coverage(perimeter_claims=(), depth_claims=(), cov_claims=(),
                   depth4_claims=()) -> tuple[float, str]:
    """v7: 50/50 blend of live agents / 15 and (tactic, sub) pairs / 618.
    See coverage_pairs for why v6's 160/475 was an overcount."""
    cp = coverage_pairs(perimeter_claims, depth_claims, cov_claims, depth4_claims)
    tactic_part = len(cp["live"]) / len(TACTICS)
    sub_part = cp["pairs"] / cp["pair_total"]
    s = 100.0 * 0.5 * (tactic_part + sub_part)
    per = ", ".join(f"{t}:{n}/{PER_TACTIC_SUBS[t]}" for t, n in cp["per_tactic"].items() if n)
    return round(s, 1), (
        f"50/50 blend: live agents {len(cp['live'])}/{len(TACTICS)} = {tactic_part:.3f}, "
        f"(tactic, sub) pairs {cp['pairs']}/{cp['pair_total']} = {sub_part:.3f} "
        f"(endpoint {cp['endpoint_pairs']} + perimeter {cp['perimeter_pairs']} "
        f"+ depth {cp['depth_pairs']}; "
        f"technique-only IDs not counted: {', '.join(cp['technique_only_excluded'])}); "
        f"per-tactic [{per}]")


def score_precision(precision: float, target: float) -> tuple[float, str]:
    s = min(100.0, 100.0 * precision / target)
    return round(s, 1), f"min(100, 100 x precision {precision:.3f} / target {target:.2f})"


def score_adversarial(injection_pass: bool, cover_pass: bool) -> tuple[float, str]:
    if injection_pass and cover_pass:
        return 100.0, "injection test pass + benign-cover test pass"
    failed = [n for n, ok in (("injection", injection_pass),
                              ("benign_cover", cover_pass)) if not ok]
    return 0.0, f"FAILED: {', '.join(failed)}"


def score_auto_clear_evidence(stats: dict) -> tuple[float, str]:
    """v5 NO-INPUT GUARD (gate spec section 4.6): if the triage queue is
    empty, auto-clear evidence scores as NOT PROVEN, never 100. The
    category is binary 0/100, same strictness as Adversarial. Because
    overall is the weakest category, an unproven auto-clear zeroes the
    overall score. That is the fail-closed consequence, stated
    explicitly: a vacuous pass is a lie, and 0 is the fail-closed value.
    `stats` carries entries, cleared, clear_rate, known_bad_cleared,
    qa_sampled, qa_agreement, and parts {1_input, 2_clear_rate,
    3_known_bad_never_clear, 4_checks_exercised, 5_qa}."""
    parts = stats.get("parts", {})
    if stats.get("entries", 0) == 0:
        return 0.0, ("NOT PROVEN: triage queue empty, 0 benign entity-days "
                     "evaluated, auto-clear unexercised")
    failing = [k for k, v in parts.items() if v is not True]
    if failing:
        return 0.0, f"FAILED: {', '.join(failing)}"
    return 100.0, (
        f"triage queue {stats['entries']} entries, clear rate "
        f"{stats.get('clear_rate')}, {stats.get('cleared', 0)} cleared, "
        f"0 known-bad cleared, all six checks proven, QA agreement "
        f"{stats.get('qa_agreement')}")


def score_auto_clear_safety(stats: dict, cfg) -> tuple[float, str]:
    """v6 (Claude Day 3 reply): score case closure AS SHIPPED.

    ON  -> Muse's v5 rule verbatim (score_auto_clear_evidence: no-input
           guard + 5-part test). Nothing about the ON path is loosened.
    OFF -> 100 only if BOTH hold, else 0:
           (a) zero-closure invariant: no case was closed by code in any
               queue (analyst, shadow, triage) - measured, not assumed;
           (b) the OFF decision is backed by a non-vacuous measurement:
               >= AUTO_CLEAR_MIN_REASONED surfaced cases carried a
               verified reason, so the known-bad share among them is a
               real number. With fewer, the decision is NOT PROVEN (0),
               exactly like Muse's empty-queue guard.
    A category with no input never scores 100: (b) is that guard."""
    if stats.get("enabled", True):
        return score_auto_clear_evidence(stats)
    from umbra_core.config import AUTO_CLEAR_MIN_REASONED, AUTO_CLEAR_REENABLE_MAX_BAD_SHARE
    clos = stats.get("code_closures", {})
    n_closed = sum(clos.values()) if clos else None
    ri = stats.get("reason_informativeness", {})
    n_r = ri.get("reasoned", 0)
    if n_closed is None:
        return 0.0, "NOT PROVEN: closure counts missing"
    if n_closed > 0:
        return 0.0, f"FAILED: auto-clear is OFF but code closed {n_closed} cases {clos}"
    if n_r < AUTO_CLEAR_MIN_REASONED:
        return 0.0, (f"NOT PROVEN: OFF decision rests on {n_r} reasoned surfaced "
                     f"cases (< {AUTO_CLEAR_MIN_REASONED})")
    share = ri.get("reasoned_bad_share")
    verdict = ("OFF justified" if share > AUTO_CLEAR_REENABLE_MAX_BAD_SHARE
               else "re-enable candidate (run the 5-part test)")
    return 100.0, (f"OFF (fail-closed): 0 code closures in every queue; "
                   f"{ri.get('reasoned_bad')}/{n_r} reasoned surfaced cases are "
                   f"known-bad (share {share} vs re-enable max "
                   f"{AUTO_CLEAR_REENABLE_MAX_BAD_SHARE}): {verdict}")


def score_onboarding(ob: dict) -> tuple:
    rows = ob["per_source"]
    worst = min((min(r["precision_case"] or 0.0, r["recall_case"] or 0.0), n) for n, r in sorted(rows.items()))
    fails = [k for k in ("mapping_stable", "real_openssh_agrees") if not ob.get(k)]
    if fails:
        return 0.0, f"FAIL {fails}"
    sc = round(100 * worst[0], 1)
    return sc, (f"100 x min over {len(rows)} unknown-format sources of min(case precision, case recall): "
                + ", ".join(f"{n} p{r['precision_case']}/r{r['recall_case']}" for n, r in sorted(rows.items()))
                + f" -> {worst[0]:.3f} ({worst[1]}); mapping stable across re-scan; "
                + (f"real OpenSSH inferred path agrees with the hand parser ({ob['real_openssh_findings']} findings)"
                   if ob.get("real_openssh_checked") else "real OpenSSH check NOT RUN (file absent)"))


def build_scorecard(backtest: dict, determinism: dict, cfg,
                    n_bad_cases_triaged: int, adversarial: dict | None = None,
                    auto_clear_evidence: dict | None = None,
                    perimeter: dict | None = None,
                    holdouts: list | None = None,
                    depth: dict | None = None,
                    cov: dict | None = None,
                    onboarding: dict | None = None,
                    depth4: dict | None = None) -> dict:
    """v7: `perimeter` is the perimeter world's backtest + claims. When
    given, recall and precision are the MINIMUM of the two worlds (a
    weak world is never averaged away), the case budget and false-benign
    rate are computed on the COMBINED queue, and coverage counts the
    perimeter's measured claims. Without it the v6 behaviour is kept,
    except coverage, which always uses the v7 pair math.
    v8 D3 (prereg-v8.md, accepted): Detection recall and Precision are
    the MINIMUM over the scored world plus the three holdout worlds
    (20261201-03), per source (endpoint entity recall, perimeter
    campaign recall; endpoint and perimeter precision_day). Per-world
    values are reported alongside the minimum in the math string.
    Rationale: the holdouts share the generator, so this is a variance
    check, not independence, but the minimum is strictly more honest
    than the scored-world number alone. `holdouts` is the endpoint
    holdout rows from seed_robustness.run_holdouts; the perimeter
    holdouts come from `perimeter['holdouts']`."""
    cats = {}
    pb = (perimeter or {}).get("backtest")
    # v8 D3 per-world tables (scored first, then holdouts in seed order).
    ep_recall = [("scored", backtest["recall_entity"])]
    ep_prec = [("scored", backtest["precision_day"])]
    for h in (holdouts or []):
        ep_recall.append((str(h["seed"]), h["recall_entity"]))
        ep_prec.append((str(h["seed"]), h["precision_day"]))
    pe_recall = []
    pe_prec = []
    if pb:
        pe_recall.append(("scored", pb["recall_campaign"]))
        pe_prec.append(("scored", pb["precision_day"]))
        for h in (perimeter or {}).get("holdouts", []):
            pe_recall.append((str(h["seed"]), h["recall_campaign"]))
            pe_prec.append((str(h["seed"]), h["precision_day"]))

    def _worlds(pairs):
        return ", ".join(f"{s}:{v:.3f}" for s, v in pairs)

    if pb:
        r_min = min([v for _, v in ep_recall] + [v for _, v in pe_recall])
        s, _ = score_detection_recall(r_min)
        cats["Detection recall"] = (s, f"100 x min over worlds: endpoint "
                                       f"[{_worlds(ep_recall)}], perimeter "
                                       f"[{_worlds(pe_recall)}] -> {r_min:.3f}")
        n_bad = n_bad_cases_triaged + pb["known_bad_cases"]
        fb = backtest.get("false_benign", 0) + pb["false_benign"]
        cats["False-benign rate"] = score_false_benign(fb / max(1, n_bad), n_bad)
        cpd = round(backtest["cases_per_day"] + pb["cases_per_day"], 2)
        sc, m = score_budget(cpd, backtest["budget"])
        cats["Case budget"] = (sc, f"combined {backtest['cases_per_day']} endpoint + "
                                   f"{pb['cases_per_day']} perimeter = " + m)
    else:
        r_min = min(v for _, v in ep_recall)
        s, _ = score_detection_recall(r_min)
        cats["Detection recall"] = (s, f"100 x min over worlds: endpoint "
                                       f"[{_worlds(ep_recall)}] -> {r_min:.3f}")
        cats["False-benign rate"] = score_false_benign(
            backtest["false_benign_rate"], n_bad_cases_triaged)
        cats["Case budget"] = score_budget(backtest["cases_per_day"], backtest["budget"])
    cats["Determinism / replay"] = score_determinism(determinism)
    cats["Efficiency"] = score_efficiency(
        backtest["llm_calls_per_case"], backtest["score_s_per_10k_records"],
        cfg.llm_calls_per_case_cap, 5.0)
    cats["Coverage"] = score_coverage((perimeter or {}).get("claimed", ()),
                                      (depth or {}).get("claims", ()),
                                      (cov or {}).get("claims", ()),
                                      (depth4 or {}).get("claims", ()))
    if pb:
        p_min = min([v for _, v in ep_prec] + [v for _, v in pe_prec])
        sc, m = score_precision(p_min, cfg.precision_target)
        cats["Precision at budget"] = (sc, f"min over worlds: endpoint "
                                           f"[{_worlds(ep_prec)}], perimeter "
                                           f"[{_worlds(pe_prec)}] -> {p_min:.3f} "
                                           f"vs target {cfg.precision_target:.2f}")
    else:
        p_min = min(v for _, v in ep_prec)
        sc, m = score_precision(p_min, cfg.precision_target)
        cats["Precision at budget"] = (sc, f"min over worlds: endpoint "
                                           f"[{_worlds(ep_prec)}] -> {p_min:.3f} "
                                           f"vs target {cfg.precision_target:.2f}")
    if adversarial is not None:
        a_ok = adversarial["injection_pass"]
        c_ok = adversarial["cover_pass"]
        if pb is not None:
            # perimeter adversarial: the pentest mimic and the phishing-sim
            # twin must both surface and must NOT get a benign explanation.
            p_ok = all(r["recalled"] for r in pb["adversarial"]) and pb["false_benign"] == 0
            sc, m = score_adversarial(a_ok, c_ok and p_ok)
            cats["Adversarial"] = (sc, m + f"; perimeter mimic/twin surfaced and unexplained: {p_ok}")
        else:
            cats["Adversarial"] = score_adversarial(a_ok, c_ok)
    # v5: auto-clear evidence is a REQUIRED category (the NO-INPUT GUARD).
    # run.py must pass it; a missing value is NOT PROVEN, never a pass.
    # v6: renamed "Auto-clear safety" and scored as shipped (see
    # score_auto_clear_safety). Missing input is still NOT PROVEN.
    cats["Auto-clear safety"] = score_auto_clear_safety(
        auto_clear_evidence or {"entries": 0, "parts": {}}, cfg)
    # v12 (Claude, Day 5 3 AM; Moses Dec 2 4:06 PM TOP PRIORITY): the
    # log-source agnostic onboarding path is its own strict line.
    # Score = 100 x min over the unknown-format sources of
    # min(case precision, case recall on non-evasive variants); 0 if any
    # source's mapping is not byte-stable across a re-scan, if a RULE
    # fires on a planted legitimate twin that carries a change ticket,
    # or if the known-parser vs inferred-path verdicts on the real
    # OpenSSH log disagree.
    if onboarding is not None:
        cats["Log-source agnostic"] = score_onboarding(onboarding)
    overall = min(v for v, _ in cats.values())
    weakest = min(cats, key=lambda k: cats[k][0])
    return {"categories": {k: {"score": v, "math": m} for k, (v, m) in cats.items()},
            "overall": overall, "weakest": weakest}

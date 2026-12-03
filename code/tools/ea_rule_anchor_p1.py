"""WS-P1 measurement: RULE-anchored 2-channel rule, ON vs OFF, per world.

Measures the real code path (config flags in risk.py), not a monkeypatch:
  OFF     rule_anchor_enabled=False (v7 behaviour, must reproduce exactly)
  ON-anc  rule_anchor_enabled=True, ancestry check ON (the shipped shape)
  ON-noan rule_anchor_enabled=True, ancestry check OFF (the B6 comparison)

One score_all per seed (the OFF run); the two ON variants rebuild cases
from the same findings via build_cases + the score_all triage tail, which
is exact because scoring does not depend on the anchor flag. The OFF
rebuild is verified equal to the OFF score_all backtest before any ON
number is trusted.

Also prints the legitimate-twin empirical stats: per RULE detector, the
benign vs known-bad fire days in the test window, and the benign days that
WOULD anchor if the detector qualified (risk >= bar, exactly 2 channels,
>= 2 families, detector at pct 1.0 on a non-sequence channel).

Usage: python tools/ea_rule_anchor_p1.py [seeds...]
Default seeds: range 20261131, scored 20261130, holdouts 20261201-03.
"""
import sys
from collections import Counter, defaultdict
from dataclasses import replace

sys.path.insert(0, '.')

from umbra_val.config import DEFAULT
from umbra_val.detectors import DETECTORS
from umbra_val.generate import generate
from umbra_val.risk import (RULE_ANCHOR_TWIN_VERDICTS, build_cases,
                            entity_risk)
from umbra_val.triage import triage_case
from umbra_val.validate import backtest, score_all

RULE_DETECTORS = [d for d, (fam, *_r) in DETECTORS.items() if fam == "RULE"]
SEEDS = [int(s) for s in sys.argv[1:]] or [20261131, 20261130, 20261201,
                                           20261202, 20261203]


def rebuild(run, records, registries, cfg):
    """Re-run case building + triage from a score_all run's findings.

    Replicates the score_all tail exactly (same ctx construction, same
    by_user_days, same triage_case calls). Only build_cases input that
    changes across variants is cfg.
    """
    records_by_key = {(r.user_id, r.day): r for r in records}
    shadow, ledger_out, triage_out, triage_routing = [], [], [], {}
    cases = build_cases(run["findings_by_key"], records_by_key, cfg,
                        run["gap_by_key"], shadow_out=shadow,
                        ledger_out=ledger_out, triage_out=triage_out,
                        triage_routing_out=triage_routing)
    ctx = {"open_cases": {}, "pack_graduated": defaultdict(lambda: True),
           "autoclears_today": Counter()}
    by_user_days = defaultdict(list)
    for c in cases:
        by_user_days[c.user_id].append(c.day)
    verdicts = []
    for case in cases:
        rec = records_by_key[(case.user_id, case.day)]
        ctx["open_cases"] = {case.user_id: sum(
            1 for d in by_user_days[case.user_id]
            if case.day - 7 < d <= case.day)}
        verdicts.append(triage_case(case, rec, registries, ctx, cfg))
    sctx = {"open_cases": {}, "pack_graduated": defaultdict(lambda: True),
            "autoclears_today": Counter()}
    shadow_verdicts = []
    for case in shadow:
        rec = records_by_key[(case.user_id, case.day)]
        sctx["open_cases"] = {case.user_id: sum(
            1 for d in by_user_days[case.user_id]
            if case.day - 7 < d <= case.day)}
        shadow_verdicts.append(triage_case(case, rec, registries, sctx, cfg))
    return {"cases": cases, "verdicts": verdicts, "shadow": shadow,
            "shadow_verdicts": shadow_verdicts, "cfg": cfg,
            "findings_by_key": run["findings_by_key"],
            "gap_by_key": run["gap_by_key"],
            "elapsed_s": run["elapsed_s"],
            "n_test_records": sum(
                1 for r in records
                if cfg.train_days <= r.day < cfg.n_days)}


def _summary(b):
    return {"cases": b["cases"], "cpd": b["cases_per_day"],
            "prec": b["precision_day"], "rec_e": b["recall_entity"],
            "rec_d": b["recall_day"], "fb": b["false_benign"],
            "lsass": b["recall_by_attack_type"].get("lsass"),
            "privesc": b["recall_by_attack_type"].get("privesc")}


def twin_stats(run, records, cfg):
    """Per RULE detector: benign vs known-bad fire days, and benign days
    that WOULD anchor if the detector qualified (twin-risk measure)."""
    rec_by_key = {(r.user_id, r.day): r for r in records}
    by_user = defaultdict(list)
    for (_u, _d), fl in run["findings_by_key"].items():
        by_user[_u].extend(fl)
    out = {}
    for det in RULE_DETECTORS:
        bad, benign, would = set(), set(), set()
        for (u, d), fs in run["findings_by_key"].items():
            hits = [f for f in fs if f.detector_id == det]
            if not hits:
                continue
            rec = rec_by_key[(u, d)]
            if rec.known_bad:
                bad.add((u, d))
            else:
                benign.add((u, d))
                window = [f for f in by_user[u] if d - 1 <= f.day <= d]
                score, fams, _t, chs = entity_risk(window, d, cfg)
                gap = run["gap_by_key"].get((u, d))
                if gap is not None and gap.score >= cfg.gap_surface_bar \
                        and not gap.suppressed:
                    score += min(40.0, gap.score * 0.4)
                    chs = set(chs) | {"logging"}
                bar = cfg.t_critical if (rec.privileged or rec.critical) \
                    else cfg.t_surface
                if score >= bar and len(fams) >= 2 and len(chs) == 2 \
                        and any(f.pct >= 1.0
                                and f.channel not in ("seq", "multi")
                                and f.channel in chs for f in hits):
                    would.add((u, d))
        out[det] = {"bad_days": len(bad), "benign_days": len(benign),
                    "would_anchor_benign": len(would),
                    "qualifies": RULE_ANCHOR_TWIN_VERDICTS[det][0]}
    return out


def anchor_cases(cases):
    """Anchor-surfaced cases with their anchor detectors."""
    out = []
    for c in cases:
        if not c.rule_anchor:
            continue
        dets = sorted({f.detector_id for f in c.window
                       if f.family == "RULE" and f.pct >= 1.0
                       and f.channel not in ("seq", "multi")})
        out.append({"key": f"{c.user_id}:{c.day}", "attack": c.attack_type,
                    "known_bad": c.known_bad, "risk": round(c.risk, 1),
                    "channels": sorted(c.channels),
                    "anchor_detectors": dets,
                    "privileged": c.privileged, "critical": c.critical})
    return out


for seed in SEEDS:
    cfg = replace(DEFAULT, seed=seed)
    _ents, records, regs = generate(cfg)
    base_run = score_all(records, regs, cfg)
    base = _summary(backtest(base_run, records, cfg))
    # OFF rebuild must reproduce the score_all backtest exactly.
    off_re = _summary(backtest(
        rebuild(base_run, records, regs, cfg), records, cfg))
    assert off_re == base, (seed, "OFF rebuild diverged", off_re, base)
    variants = {}
    for label, vc in (
            ("ON-anc", replace(cfg, rule_anchor_enabled=True)),
            ("ON-noan", replace(cfg, rule_anchor_enabled=True,
                                rule_anchor_ancestry_check=False))):
        r = rebuild(base_run, records, regs, vc)
        variants[label] = (_summary(backtest(r, records, vc)),
                           anchor_cases(r["cases"]))
    print(f"== seed {seed} (OFF rebuild == score_all: verified)")
    for label, s in (("OFF", base), ("ON-anc", variants["ON-anc"][0]),
                     ("ON-noan", variants["ON-noan"][0])):
        print(f"  {label:7s} rec_e={s['rec_e']:.3f} rec_d={s['rec_d']:.3f} "
              f"prec={s['prec']:.3f} cpd={s['cpd']:.2f} fb={s['fb']} "
              f"cases={s['cases']} lsass={s['lsass']} "
              f"privesc={s['privesc']}")
    for label in ("ON-anc", "ON-noan"):
        ac = variants[label][1]
        print(f"  {label} anchor cases ({len(ac)}): {ac}")
    noan_keys = {a["key"] for a in variants["ON-noan"][1]}
    anc_keys = {a["key"] for a in variants["ON-anc"][1]}
    print(f"  ancestry-blocked anchor cases: "
          f"{sorted(noan_keys - anc_keys) or 'none'}")
    tw = twin_stats(base_run, records, cfg)
    print("  twin stats (test window fire days):")
    for det in RULE_DETECTORS:
        t = tw[det]
        print(f"    {det:28s} qualifies={t['qualifies']!s:5s} "
              f"bad={t['bad_days']:2d} benign={t['benign_days']:2d} "
              f"would_anchor_benign={t['would_anchor_benign']}")

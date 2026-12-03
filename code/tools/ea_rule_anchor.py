"""Diagnostic only (not shipped): RULE-anchored 2-channel corroboration.
Rule under test: a non-privileged entity also surfaces when risk >= bar,
>= 2 families, exactly 2 channels, and a RULE-family finding with pct 1.0
is in the window on a channel other than 'seq'."""
import sys, dataclasses; sys.path.insert(0,'.')
from umbra_val import risk as R
from umbra_val.config import DEFAULT
from umbra_val.generate import generate
from umbra_val.validate import score_all, backtest
orig = R.should_surface
state = {"win": None}
orig_er = R.entity_risk
def er(findings, now_day, cfg=DEFAULT):
    state["win"] = findings
    return orig_er(findings, now_day, cfg)
def ss(score, families, privileged, critical, cfg=DEFAULT, channels=None, rule_hit=False, gap_exception=False):
    if orig(score, families, privileged, critical, cfg, channels, rule_hit, gap_exception): return True
    bar = cfg.t_critical if (privileged or critical) else cfg.t_surface
    if score < bar or len(families) < 2 or channels is None or len(channels) != 2: return False
    return any(f.family == "RULE" and f.pct >= 1.0 and f.channel not in ("seq", "multi") for f in (state["win"] or []))
for seed in (int(sys.argv[1]),):
    cfg = dataclasses.replace(DEFAULT, seed=seed)
    ents, recs, regs = generate(cfg)
    base = backtest(score_all(recs, regs, cfg), recs, cfg)
    R.should_surface, R.entity_risk = ss, er
    exp = backtest(score_all(recs, regs, cfg), recs, cfg)
    R.should_surface, R.entity_risk = orig, orig_er
    for k in ("cases", "cases_per_day", "precision_day", "recall_entity", "recall_day", "false_benign"):
        print(seed, k, base[k], "->", exp[k])
    for a in ("lsass", "privesc", "persist", "spray", "impact", "collect", "rdp"):
        print("  ", a, base["recall_by_attack_type"].get(a), "->", exp["recall_by_attack_type"].get(a))

import sys, json
from dataclasses import replace
sys.path.insert(0, sys.argv[1])
from umbra_val import detectors as D
from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.validate import score_all, backtest
out = {}
for seed in (cfg.range_seed, cfg.seed, 20261201, 20261202, 20261203):
    c = replace(cfg, seed=seed)
    _e, recs, reg = generate(c)
    for arm in ("v10", "r8_seq_off"):
        D.NON_CORROBORATING.discard("seq")
        if arm == "r8_seq_off":
            D.NON_CORROBORATING.add("seq")
        bt = backtest(score_all(recs, reg, c), recs, c)
        out[f"{seed}:{arm}"] = {k: bt[k] for k in ("cases", "cases_per_day", "precision_day",
                                                   "recall_entity", "recall_day", "false_benign")}
        print(seed, arm, json.dumps(out[f"{seed}:{arm}"], sort_keys=True), flush=True)
D.NON_CORROBORATING.discard("seq")
print(json.dumps(out, sort_keys=True))

import sys, json
from dataclasses import replace
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.validate import score_all, backtest
out = {}
for seed in (cfg.range_seed, cfg.seed, 20261201, 20261202, 20261203):
    for arm in ("v10", "r9"):
        c = replace(cfg, seed=seed, seq_category_ancestry=(arm == "r9"))
        _e, recs, reg = generate(c)
        run = score_all(recs, reg, c)
        bt = backtest(run, recs, c)
        o = {k: bt[k] for k in ("cases", "cases_per_day", "precision_day",
                                "recall_entity", "recall_day", "false_benign")}
        o["spray"] = bt["recall_by_attack_type"].get("spray")
        out[f"{seed}:{arm}"] = o
        print(seed, arm, json.dumps(o, sort_keys=True), flush=True)
print(json.dumps(out, sort_keys=True))

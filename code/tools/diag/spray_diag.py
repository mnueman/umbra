import sys, json
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.validate import score_all
_e, recs, reg = generate(cfg)
run = score_all(recs, reg, cfg)
sp = [r for r in recs if r.known_bad and r.attack_type == "spray"]
cases = {(c.user_id, c.day): c for c in run["cases"]}
for r in sp:
    print(r.user_id, r.day, "failed", r.failed_logons, "accts", r.distinct_accounts, "logons", r.logons,
          "case", (r.user_id, r.day) in cases)
print(sorted(run.keys()))
import numpy as np
for r in sp:
    fs = run["findings_by_key"].get((r.user_id, r.day), [])
    print(r.user_id, r.day, [(f.detector_id, f.channel, round(f.pct, 3)) for f in fs])
nm = [x for x in run["near_miss_ledger"] if (getattr(x, "user_id", None) or (x.get("user_id") if isinstance(x, dict) else None), getattr(x, "day", None) or (x.get("day") if isinstance(x, dict) else None)) in {(r.user_id, r.day) for r in sp}]
print("near-miss entries", len(nm), nm[:6])
test = [r for r in recs if r.day >= cfg.train_days and not r.known_bad]
fl = np.array([r.failed_logons for r in test]); da = np.array([r.distinct_accounts for r in test])
print("benign test failed p50/p99/p999/max", np.percentile(fl, [50, 99, 99.9]), fl.max(), "accts", np.percentile(da, [50, 99, 99.9]), da.max())
print("benign days failed>=45 and accts>=25:", int(((fl >= 45) & (da >= 25)).sum()), "of", len(test))

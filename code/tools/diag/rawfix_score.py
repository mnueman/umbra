"""Re-score the scored world with every DayRecord's exec counts set to
what raw logs can represent (roundtrip._exec_plan). Diagnostic."""
import sys, json
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.roundtrip import _exec_plan
from umbra_val.validate import score_all, backtest
_e, recs, reg = generate(cfg)
changed = changed_bad = 0
for r in recs:
    t, p, _n = _exec_plan(r)
    if (t, p) != (int(r.proc_execs), int(r.powershell)):
        changed += 1; changed_bad += bool(r.known_bad)
        r.proc_execs, r.powershell = t, p
bt = backtest(score_all(recs, reg, cfg), recs, cfg)
print(json.dumps({"records_changed": changed, "known_bad_changed": changed_bad,
                  **{k: bt[k] for k in ("cases", "cases_per_day", "precision_day", "recall_entity", "recall_day", "false_benign")}}, sort_keys=True))

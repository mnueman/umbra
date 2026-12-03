"""How many surfaced cases need the seq channel to reach their channel
count? seq reads 'categories', which the other channels' events also
produce, so a seq-dependent case may be one observation counted twice."""
import sys, json
from collections import Counter
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.validate import score_all
_e, recs, reg = generate(cfg)
run = score_all(recs, reg, cfg)
rk = {(r.user_id, r.day): r for r in recs}
c0 = run["cases"][0]
print([a for a in dir(c0) if not a.startswith("_")][:40])
dep, dep_bad, tot = 0, 0, 0
kinds = Counter()
for c in run["cases"]:
    ch = set(getattr(c, "channels", []) or [])
    tot += 1
    if "seq" in ch and len(ch - {"seq"}) < cfg.min_channels:
        dep += 1
        bad = rk[(c.user_id, c.day)].known_bad
        dep_bad += bad
        kinds[(tuple(sorted(ch)), bool(getattr(c, "rule_anchor", False)), bad)] += 1
print(json.dumps({"cases": tot, "seq_needed": dep, "seq_needed_known_bad": dep_bad}))
for k, v in kinds.most_common(12): print(k, v)

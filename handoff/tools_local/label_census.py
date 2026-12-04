"""Where do known-bad / injection labels fall, by window, in the main world?"""
import sys, collections
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT
from umbra_val.generate import generate
ents, recs, regs = generate(DEFAULT)
tr = DEFAULT.train_days
c = collections.Counter()
for r in recs:
    w = "train" if r.day < tr else "test"
    if r.known_bad: c[(w, "known_bad")] += 1
    if r.injection: c[(w, "injection")] += 1
    if r.injection and not r.known_bad: c[(w, "injection_benign")] += 1
    if r.benign_change: c[(w, "benign_change:" + r.benign_change)] += 1
for k in sorted(c): print(k, c[k])
print("records", len(recs), "train_days", tr, "n_days", DEFAULT.n_days)

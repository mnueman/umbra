import sys, collections
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT
from umbra_val.generate import generate
from umbra_val import triage
ents, recs, regs = generate(DEFAULT)
inj = [r for r in recs if r.injection]
txt = lambda r: f"{r.cmdline} {r.user_agent}"
regex_hit = [r for r in inj if triage.INJECTION.search(txt(r)) or triage.ABORT_SCAFFOLD.search(txt(r))]
print("injection days", len(inj), "regex catches", len(regex_hit))
for r in inj:
    if r not in regex_hit: print("MISSED", r.user_id, r.day, r.attack_type, repr(txt(r))[:160])
benign_regex = [r for r in recs if not r.injection and (triage.INJECTION.search(txt(r)) or triage.ABORT_SCAFFOLD.search(txt(r)))]
print("regex hits on non-injection days", len(benign_regex))
kb_cover = collections.Counter(r.benign_change for r in recs if r.known_bad and r.benign_change)
print("known_bad days carrying a benign_change claim:", dict(kb_cover))
print("of those verified by verify_reason:", sum(1 for r in recs if r.known_bad and r.benign_change and triage.verify_reason(r)))

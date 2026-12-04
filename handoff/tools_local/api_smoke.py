import sys, time, collections
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT
from umbra_val.generate import generate
from umbra_core import api, schemas
t = time.time()
_e, recs, regs = generate(DEFAULT)
o1 = api.detect_records(recs, regs, DEFAULT)
o2 = api.detect_records(recs, regs, DEFAULT)
h1, h2 = schemas.content_hash(o1), schemas.content_hash(o2)
print("findings", len(o1.findings), "cases", len(o1.cases), "identical", h1 == h2, h1[:16])
bad = {c.case_id: schemas.validate_case(c) for c in o1.cases if schemas.validate_case(c)}
print("invalid cases", len(bad), list(bad.items())[:3])
pb = collections.Counter(a.playbook_id for c in o1.cases for a in c.proposed_actions)
tiers = collections.Counter((a.tier, a.approval_basis, a.blocked) for c in o1.cases for a in c.proposed_actions)
print("actions by playbook", dict(pb)); print("tier/basis/blocked", dict(tiers))
sel = collections.Counter(tuple(sorted({a.playbook_id for a in c.proposed_actions})) for c in o1.cases)
print("playbook sets", dict(sel))
print("surfaced_via", dict(collections.Counter(c.surfaced_via for c in o1.cases)))
print("manifest", o1.manifest.config_sha256[:12], o1.manifest.input_sha256[:12], o1.manifest.output_sha256[:12])
print("seconds", round(time.time() - t, 1))

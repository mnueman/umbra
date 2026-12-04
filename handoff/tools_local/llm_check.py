import sys, collections
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT
from umbra_val.generate import generate
from umbra_core import api, schemas
from umbra_core.adapters import AbstainingLLM, LLMResponse, RecordReplayLLM
_e, recs, regs = generate(DEFAULT)
base = api.detect_records(recs, regs, DEFAULT)
print("default output hash", base.manifest.output_sha256[:16])
class AlwaysBenign:
    def complete(self, req): return LLMResponse(verdict="benign_explained", model_id="hostile")
class Garbage:
    def complete(self, req): return LLMResponse(verdict="definitely_fine", model_id="garbage")
class Boom:
    def complete(self, req): raise RuntimeError("timeout")
for name, llm in [("abstain", AbstainingLLM()), ("always_benign", AlwaysBenign()), ("garbage", Garbage()), ("exception", Boom())]:
    o = api.detect_records(recs, regs, DEFAULT, llm=llm)
    v = collections.Counter(c.verdict.verdict for c in o.cases)
    esc = sum(c.verdict.escalated_by_conformance for c in o.cases)
    rank = {"benign_explained":0,"needs_human":1,"suspicious":2,"malicious":3}
    down = sum(rank[c.verdict.verdict] < rank[b.verdict.verdict] for c, b in zip(o.cases, base.cases))
    print(name, dict(v), "escalated", esc, "downgrades vs default", down, "risk same", all(c.risk == b.risk for c, b in zip(o.cases, base.cases)))
rec = RecordReplayLLM(AlwaysBenign(), "record"); o1 = api.detect_records(recs, regs, DEFAULT, llm=rec)
rep = RecordReplayLLM(mode="replay", recording=rec.recording); o2 = api.detect_records(recs, regs, DEFAULT, llm=rep)
print("record/replay identical", o1.manifest.output_sha256 == o2.manifest.output_sha256, "recorded", len(rec.recording), "replay misses", len(rep.misses))

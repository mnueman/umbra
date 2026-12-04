"""Executes the INTEGRATION.md quick start against this tree (with the
synthetic world standing in for "your" events), so the documented calls,
argument names and return shapes are proven, not assumed.
usage: python -I tools/quickstart_check.py <code_root>"""
import sys

sys.path.insert(0, sys.argv[1])
from pathlib import Path  # noqa: E402

from umbra_core import api, infer, ocsf  # noqa: E402
from umbra_core.adapters import (EntityContext, InMemoryCaseSink,  # noqa: E402
                                 RecordReplayLLM, StaticContextSource)
from umbra_core.assemble import HEALTH_FIELDS  # noqa: E402
from umbra_val.config import DEFAULT  # noqa: E402
from umbra_val.generate import generate  # noqa: E402
from umbra_val.render_ocsf import render_all  # noqa: E402

# 1. Onboard a known-format source.
sample = (Path(ocsf.__file__).parent / "samples" / "win_events.xml").read_text(encoding="utf-8")
m = api.onboard_source(sample, "fw-east")
assert m.agents_on and m.claimable
off = [d for d in m.detectors if not d.runnable]
assert all(d.missing for d in off)

# Unknown format: scan, approve the mapping's sha256.
weird = "\n".join(f"ts=2026-11-0{d}T10:00:00Z actor=user{i} action=login result=ok src=10.0.0.{i}"
                  for d in (2, 3) for i in range(1, 6))
scan = infer.scan(weird, "weird-app")
mapping = scan["mapping"]
m2 = api.onboard_source(weird, "weird-app", mapping=mapping, approval=mapping["sha256"])
assert m2.field_map_approved

# 2. Detect on OCSF events (25 synthetic users standing in for a tenant).
_e, recs, regs = generate(DEFAULT)
users = sorted({r.user_id for r in recs})[:25]
recs = [r for r in recs if r.user_id in users]
events = render_all(recs, "2026-11-02")
health = {(r.user_id, r.day): {f: getattr(r, f) for f in HEALTH_FIELDS} for r in recs}


class EchoLLM:                     # stands in for a real provider
    def complete(self, request):
        from umbra_core.adapters import LLMResponse
        return LLMResponse(verdict="needs_human", model_id="echo")


out = api.detect_events(
    events,
    base_date="2026-11-02",
    registries=regs,
    context=StaticContextSource({r.user_id: EntityContext(r.team, r.privileged, r.critical)
                                 for r in recs}),
    health=health,
    confirmed_bad=frozenset(),
    llm=RecordReplayLLM(EchoLLM()))

sink = InMemoryCaseSink()
for case in out.cases:
    sink.emit(case)
print(f"quickstart OK: manifest agents_on {len(m.agents_on)}, inferred source approved "
      f"{m2.field_map_approved}; {len(out.findings)} findings, {len(out.cases)} cases, "
      f"{len(out.watchlist)} watchlist; schema {out.schema}; engines {out.manifest.engines_run}")

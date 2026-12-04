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
# 3. The perimeter engine (INTEGRATION.md 5e), both entry points. The
# synthetic perimeter world's attack actors stand in for your edge, DNS,
# mail, CT and proxy feeds.
from umbra_core.perim_assemble import PerimeterAssembler  # noqa: E402
from umbra_core.schemas import validate_case  # noqa: E402
from umbra_val.perimeter import generate_perimeter  # noqa: E402
from umbra_val.render_perimeter import Renderer, perimeter_inputs  # noqa: E402

pw = generate_perimeter(DEFAULT.seed)
links = {r.day for r in pw["records"] if r.f.get("mail_linked_new_sender")}
keys = {r.key for r in pw["records"] if r.known_bad or (r.kind == "snd" and (r.day == 0 or r.day in links))}
inputs = perimeter_inputs(pw)
day_batches = list(Renderer(pw, only_keys=keys).days())
perimeter_events = [e for _d, evs in day_batches for e in evs]
out_p = api.detect_events([], "2026-11-02", {}, perimeter=inputs, perimeter_events=perimeter_events)
asm = PerimeterAssembler("2026-11-02", inputs)
for day_index, day_events in day_batches:
    asm.add_day(day_index, day_events)
out_s = api.detect_perimeter(asm, "2026-11-02", inputs)
pcases = [c for c in out_p.cases if c.engine == "perimeter"]
assert pcases and all(validate_case(c) == [] for c in pcases)
assert [c.case_id for c in pcases] == [c.case_id for c in out_s.cases]
assert "perimeter" in out_p.manifest.engines_run

print(f"quickstart OK: manifest agents_on {len(m.agents_on)}, inferred source approved "
      f"{m2.field_map_approved}; {len(out.findings)} findings, {len(out.cases)} cases, "
      f"{len(out.watchlist)} watchlist; schema {out.schema}; engines {out.manifest.engines_run}; "
      f"perimeter: {len(perimeter_events)} events, {len(pcases)} cases, list and streaming agree")

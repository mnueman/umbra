"""P-ASSEMBLE parity measurement (PREREG-v14-ADDENDUM-1).

usage: python -I tools/assemble_parity.py <code_root> [--quick]

1. field parity: generator DayRecords -> render_ocsf -> assemble, field by
   field on every core DayRecord field not in NOT_REPRESENTABLE.
2. pipeline parity: _hash_outputs and backtest metrics of score_all on the
   generator records vs the assembled records (labels re-attached by key,
   same confirmed_bad set).
3. order independence: assembled records identical for 3 seeded shuffles.
Writes a JSON report to stdout.
"""
import dataclasses
import json
import random
import sys
import time
from collections import Counter

sys.path.insert(0, sys.argv[1])
from umbra_core.adapters import EntityContext, StaticContextSource  # noqa: E402
from umbra_core.assemble import assemble  # noqa: E402
from umbra_core.records import DayRecord as CoreRec  # noqa: E402
from umbra_val.config import DEFAULT  # noqa: E402
from umbra_val.generate import DayRecord as LabRec, generate  # noqa: E402
from umbra_val.render_ocsf import NOT_REPRESENTABLE, render_all  # noqa: E402
from umbra_val.validate import _hash_outputs, backtest, score_all  # noqa: E402

BASE = "2026-11-02"
t0 = time.time()
_e, recs, regs = generate(DEFAULT)
ctx = StaticContextSource({r.user_id: EntityContext(r.team, r.privileged, r.critical) for r in recs})
claims = {(r.user_id, r.day): r.benign_change for r in recs if r.benign_change}
from umbra_core.assemble import HEALTH_FIELDS  # noqa: E402
USE_HEALTH = "--no-health" not in sys.argv
health = ({(r.user_id, r.day): {f: getattr(r, f) for f in HEALTH_FIELDS} for r in recs}
          if USE_HEALTH else None)
events = render_all(recs, BASE)
asm = assemble(events, BASE, context=ctx, registries=regs, claims=claims, health=health)

core_fields = [f.name for f in dataclasses.fields(CoreRec)]
cmp_fields = [f for f in core_fields if f not in NOT_REPRESENTABLE
              or (USE_HEALTH and f in HEALTH_FIELDS)]
gen_by = {(r.user_id, r.day): r for r in recs}
asm_by = {(r.user_id, r.day): r for r in asm}


def norm(v):
    return round(float(v), 6) if isinstance(v, float) else v


dis = Counter()
examples = {}
missing = sorted(set(gen_by) - set(asm_by))
extra = sorted(set(asm_by) - set(gen_by))
for k in sorted(set(gen_by) & set(asm_by)):
    g, a = gen_by[k], asm_by[k]
    for f in cmp_fields:
        if norm(getattr(g, f)) != norm(getattr(a, f)):
            dis[f] += 1
            examples.setdefault(f, [])
            if len(examples[f]) < 3:
                examples[f].append({"key": f"{k[0]}:{k[1]}", "gen": str(getattr(g, f))[:80],
                                    "asm": str(getattr(a, f))[:80]})
field_report = {"records_generator": len(recs), "records_assembled": len(asm),
                "keys_missing_in_assembled": len(missing), "keys_extra_in_assembled": len(extra),
                "missing_examples": [f"{u}:{d}" for u, d in missing[:5]],
                "fields_compared": len(cmp_fields),
                "fields_with_disagreement": len(dis),
                "disagreements_total": sum(dis.values()),
                "per_field": dict(sorted(dis.items(), key=lambda x: -x[1])),
                "examples": examples}

# pipeline parity: labelled copies of the assembled records (labels from the
# generator by key; the core never reads them), same confirmed_bad.
lab_fields = [f.name for f in dataclasses.fields(LabRec) if f.name not in core_fields]
asm_lab = []
for a in asm:
    g = gen_by.get((a.user_id, a.day))
    kw = {f: getattr(a, f) for f in core_fields}
    if g is not None:
        kw.update({f: getattr(g, f) for f in lab_fields})
    asm_lab.append(LabRec(**kw))
pipe = {}
if "--quick" not in sys.argv:
    run_g = score_all(recs, regs, DEFAULT)
    run_a = score_all(asm_lab, regs, DEFAULT)
    keys = ("cases", "cases_per_day", "precision_day", "recall_entity", "recall_day", "false_benign")
    bt_g, bt_a = backtest(run_g, recs, DEFAULT), backtest(run_a, asm_lab, DEFAULT)
    pipe = {"hash_outputs_identical": _hash_outputs(run_g["cases"], run_g["verdicts"])
            == _hash_outputs(run_a["cases"], run_a["verdicts"]),
            "generator": {k: bt_g[k] for k in keys}, "assembled": {k: bt_a[k] for k in keys},
            "cases_only_in_generator": len({(c.user_id, c.day) for c in run_g["cases"]}
                                           - {(c.user_id, c.day) for c in run_a["cases"]}),
            "cases_only_in_assembled": len({(c.user_id, c.day) for c in run_a["cases"]}
                                           - {(c.user_id, c.day) for c in run_g["cases"]})}

# order independence
base_view = [[norm(getattr(r, f)) for f in core_fields] for r in asm]
order = {}
for seed in (1, 2, 3):
    ev = list(events)
    random.Random(seed).shuffle(ev)
    again = assemble(ev, BASE, context=ctx, registries=regs, claims=claims, health=health)
    order[str(seed)] = [[norm(getattr(r, f)) for f in core_fields] for r in again] == base_view

print(json.dumps({"field_parity": field_report, "pipeline_parity": pipe,
                  "order_independent": order, "events": len(events),
                  "seconds": round(time.time() - t0, 1)}, indent=1, default=str))

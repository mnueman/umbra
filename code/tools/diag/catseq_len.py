"""Category sequences from raw vs the generator: length gap and how many
generator symbols the raw path can reproduce (v10, Claude).
Usage: python3 tools/diag/catseq_len.py <tree>"""
import sys, json, statistics as st
sys.path.insert(0, sys.argv[1])
from collections import Counter
from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.roundtrip import render_ecs
from umbra_val import catseq
_e, recs, _reg = generate(cfg)
test = [r for r in recs if r.day >= cfg.train_days]
sel = [r for r in test if r.known_bad] + [r for r in test if not r.known_bad][:600]
gen_len, raw_len, col_len, sym_gen, sym_raw = [], [], [], Counter(), Counter()
for r in sel:
    text = "\n".join(render_ecs(r))
    seqs = catseq.from_text(text)
    seqc = catseq.from_text(text, collapse=True)
    raw = max(seqs.values(), key=len) if seqs else []
    col = max(seqc.values(), key=len) if seqc else []
    gen_len.append(len(r.categories)); raw_len.append(len(raw)); col_len.append(len(col))
    sym_gen.update(set(r.categories)); sym_raw.update(set(raw))
q = lambda xs: {"median": st.median(xs), "p90": sorted(xs)[int(0.9 * len(xs))], "max": max(xs)}
print(json.dumps({"entity_days": len(sel), "generator": q(gen_len), "raw": q(raw_len),
                  "raw_collapsed": q(col_len),
                  "symbol_days_generator": dict(sorted(sym_gen.items())),
                  "symbol_days_raw": dict(sorted(sym_raw.items()))}, indent=1))

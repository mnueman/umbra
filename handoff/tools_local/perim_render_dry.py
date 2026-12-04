"""Render-only feasibility pass (no assembly, no comparison)."""
import random, sys
from collections import Counter
sys.path.insert(0, ".")
from umbra_val.perimeter import generate_perimeter
from umbra_val.render_perimeter import Renderer
for seed in (20261130, 20261201, 20261202, 20261203):
    ren = Renderer(generate_perimeter(seed))
    errs, n = Counter(), 0
    ex = []
    for d in sorted(ren.by_day):
        recs = sorted(ren.by_day[d], key=lambda r: r.key)
        try:
            links = ren._links_for_day(d, recs)
        except ValueError as e:
            errs["links"] += 1; ex.append(str(e)); links = {}
        for r in recs:
            try:
                rng = random.Random(f"{r.key}|{d}")
                m = {"net": ren._net, "dom": ren._dom, "acct": ren._acct}.get(r.kind)
                if r.kind == "snd":
                    n += len(ren._snd(r, d, links.get(r.key, ())))
                elif r.kind == "host":
                    n += len(ren._host(r, d, rng))
                else:
                    n += len(m(r, d))
            except ValueError as e:
                errs[r.kind] += 1
                if len(ex) < 8: ex.append(str(e))
    print(seed, "events", n, "errors", dict(errs), ex[:8], flush=True)

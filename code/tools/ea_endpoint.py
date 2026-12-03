import sys, json, collections; sys.path.insert(0,'.')
from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.validate import score_all
from umbra_val.risk import entity_risk
ents, records, regs = generate(cfg)
run = score_all(records, regs, cfg)
F = run['findings_by_key']; C = run['cases']
case_keys = {(c.user_id, c.day) for c in C}
bad = {(r.user_id, r.day): r for r in records if r.known_bad and r.day >= cfg.train_days}
def caught(u, d): return (u, d) in case_keys or (u, d + 1) in case_keys
want = set(sys.argv[1:])
out = collections.defaultdict(list)
for (u, d), r in sorted(bad.items()):
    if r.attack_type not in want or caught(u, d): continue
    win = F.get((u, d - 1), []) + F.get((u, d), [])
    s, fam, tac, ch = entity_risk(win, d, cfg)
    priv = getattr(r, 'privileged', False)
    bar = cfg.t_critical if priv else cfg.t_surface
    reasons = []
    if s < bar: reasons.append(f"risk {s:.1f}<{bar}")
    if len(fam) < 2: reasons.append(f"families {len(fam)}")
    if len(ch) < cfg.min_channels: reasons.append(f"channels {sorted(ch)}")
    top = sorted(((f.detector_id, f.channel, round(f.pct, 3)) for f in F.get((u, d), [])), key=lambda x: -x[2])[:6]
    out[r.attack_type].append({"key": f"{u}:{d}", "risk": round(s, 1), "fam": sorted(fam), "ch": sorted(ch), "why": reasons, "top": top})
for k, v in out.items():
    print("==", k, len(v))
    for x in v[:6]: print("  ", x)
    print("   reason counts:", collections.Counter(w.split()[0] for x in v for w in x["why"]))
# worst FPs
fp = [c for c in C if not c.known_bad and not any((c.user_id, d) in bad for d in (c.day, c.day - 1))]
fp.sort(key=lambda c: -c.risk)
print("== FP count", len(fp), "of", len(C))
dets = collections.Counter(f.detector_id for c in fp for f in c.window if f.pct >= cfg.channel_min_pct)
print("FP detector mix", dets.most_common(10))
for c in fp[:8]:
    r = {(x.user_id, x.day): x for x in records}[(c.user_id, c.day)]
    print(" ", c.user_id, c.day, round(c.risk, 1), sorted(c.channels), sorted(c.families), getattr(r, 'benign_tag', None) or getattr(r, 'tag', None),
          sorted({f.detector_id for f in c.window if f.pct >= 0.99}))

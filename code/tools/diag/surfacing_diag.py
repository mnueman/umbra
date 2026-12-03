"""Diagnostic (not scored): why do attack days of a given type not surface?
For every attack day of the named types on the scored world: findings
(detector, family, channel, pct), distinct channels and families, risk,
and whether a case exists on day+0..2.
usage: python -I tools/diag/surfacing_diag.py <code_root> persist spray lsass ..."""
import sys
from collections import Counter

sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT  # noqa: E402
from umbra_val.generate import generate  # noqa: E402
from umbra_val.validate import score_all  # noqa: E402
from umbra_core.risk import entity_risk  # noqa: E402

types = set(sys.argv[2:])
_e, recs, regs = generate(DEFAULT)
run = score_all(recs, regs, DEFAULT)
fbk = run["findings_by_key"]
cases = {(c.user_id, c.day) for c in run["cases"]}
print("gate: t_surface", run["cfg"].t_surface, "min_channels", run["cfg"].min_channels)
summary = Counter()
for r in sorted(recs, key=lambda r: (r.attack_type, r.user_id, r.day)):
    at = r.attack_type.split(":")[0]
    if not r.known_bad or at not in types or r.day < DEFAULT.train_days:
        continue
    fs = fbk.get((r.user_id, r.day), [])
    ch = sorted({f.channel for f in fs})
    fam = sorted({f.family for f in fs})
    by_user = [f for (u, d), lst in fbk.items() if u == r.user_id for f in lst]
    risk = entity_risk(by_user, r.day, run["cfg"])
    risk = risk[0] if isinstance(risk, tuple) else risk
    surfaced = any((r.user_id, r.day + k) in cases for k in range(3))
    summary[(at, surfaced, len(ch))] += 1
    print(f"{at:10s} {r.user_id}:{r.day} surfaced={surfaced} risk={float(risk):6.1f} "
          f"channels={ch} families={fam} "
          f"findings={[(f.detector_id, round(f.pct, 2)) for f in fs][:6]}")
print("\n(attack, surfaced, n_channels) -> days:")
for k, v in sorted(summary.items()):
    print("  ", k, v)

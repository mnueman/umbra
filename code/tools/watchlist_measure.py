"""P-WATCHLIST measurement. usage: python -I watchlist_measure.py <code_root> <out.json>
Runs api.detect_records on the scored world in the given tree and writes
the cases (canonical JSON, schema field normalised) and watchlist stats."""
import json
import sys

sys.path.insert(0, sys.argv[1])
from umbra_core import api, schemas  # noqa: E402
from umbra_val.config import DEFAULT  # noqa: E402
from umbra_val.generate import generate  # noqa: E402

_e, recs, regs = generate(DEFAULT)
out = api.detect_records(recs, regs, DEFAULT)
cases_c = schemas.canonical(out.cases)
for c in cases_c:
    c["schema"] = "NORMALISED"
    if c.get("verdict"):
        c["verdict"]["schema"] = "NORMALISED"
    for a in c.get("proposed_actions", []):
        a["schema"] = "NORMALISED"
res = {"cases_canonical_sha256": schemas.content_hash(cases_c), "n_cases": len(out.cases)}
wl = getattr(out, "watchlist", None)
if wl is not None:
    rb = {(r.user_id, r.day): r for r in recs}
    keys = [(w.entity.id, w.day) for w in wl]
    bad = [k for k in keys if rb[k].known_bad]
    case_keys = {(c.entity.id, c.day) for c in out.cases}
    attack_days = {(r.user_id, r.day) for r in recs if r.known_bad and r.day >= DEFAULT.train_days}
    missed = attack_days - case_keys
    res.update({
        "n_watchlist": len(wl), "per_day": round(len(wl) / 30, 2),
        "watchlist_known_bad": len(bad), "precision": round(len(bad) / max(1, len(wl)), 3),
        "missed_attack_days": len(missed), "missed_in_watchlist": len(missed & set(keys)),
        "overlap_with_cases": len(set(keys) & case_keys),
        "with_actions": sum(1 for w in wl if w.proposed_actions),
        "invalid": [w.case_id for w in wl if schemas.validate_case(w)],
        "all_surfaced_via_watchlist": all(w.surfaced_via == "watchlist" for w in wl),
    })
json.dump(res, open(sys.argv[2], "w"), indent=1)
print(json.dumps(res))

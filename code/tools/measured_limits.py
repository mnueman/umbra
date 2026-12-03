"""Build the per-agent "measured limits" table for INTEGRATION.md from a
validation results.json (no re-measurement; every number is read from the
run record). usage: python -I tools/measured_limits.py <code_root> <results.json> [nobundle.json]

Per ATT&CK tactic (one Umbra agent each):
  detectors     runnable detector count per engine (endpoint / perimeter / agnostic)
  pairs         (tactic, sub-technique) pairs claimed by measurement / ATT&CK total
  scored world  recall of the scored world's behavioural attack types of this
                tactic (endpoint), and perimeter campaign recall by tactic
  depth worlds  planted variants fired / surfaced, with the corroboration
                bundle and (depth4) without it
  detector precision  min and median precision_day over this tactic's
                endpoint detectors that fired on the scored world
"""
import json
import statistics
import sys

sys.path.insert(0, sys.argv[1])
from umbra_core import agnostic  # noqa: E402
from umbra_core.config import C3_NOT_CLAIMED_PAIRS, PER_TACTIC_SUBS, TACTICS  # noqa: E402
from umbra_core.depth4 import TACTIC_OF_DEPTH4  # noqa: E402
from umbra_core.detectors import DETECTORS  # noqa: E402
from umbra_core.exec_cred import TACTIC_OF_DEPTH  # noqa: E402
from umbra_core.impair import TACTIC_OF_IMPAIR  # noqa: E402
from umbra_core.cov1517 import TACTIC_OF_COV, TACTIC_OF_COV_EXTRA  # noqa: E402
from umbra_core.perimeter import _det_table, tactic_of  # noqa: E402
from umbra_val.run import ATTACK_TYPE_TACTIC as ATTACK_TACTIC  # noqa: E402

r = json.load(open(sys.argv[2]))
nob = json.load(open(sys.argv[3])) if len(sys.argv) > 3 else None


def perim_tactic(d):
    try:
        return tactic_of(d["sub"](None, None))
    except Exception:  # noqa: BLE001
        return "Reconnaissance" if d["channel"] in ("net", "dns_auth") else "Resource Development"


# claimed pairs, exactly as scorecard.coverage_pairs counts them
pairs = {(t, s) for t, _, _, subs in TACTICS for s in subs if "." in s} - C3_NOT_CLAIMED_PAIRS
pairs |= {(tactic_of(s), s) for s in r["perimeter"]["claimed"]}
dep = {**TACTIC_OF_DEPTH, **TACTIC_OF_IMPAIR}
pairs |= {(dep[s], s) for s in set(r["depth_world"]["claims"]) | set(r["impair_world"]["claims"])}
pairs |= {(TACTIC_OF_COV[s], s) for s in r["cov_world"]["claims"]}
pairs |= {(t, s) for s, ts in TACTIC_OF_COV_EXTRA.items() if s in r["cov_world"]["claims"] for t in ts}
pairs |= {(TACTIC_OF_DEPTH4[s], s) for s in r["depth4_world"]["claims"]}

# scored-world behavioural attack recall by tactic (cov_* variants excluded:
# those are the coverage-depth days, reported under depth worlds)
rba = r["backtest"]["recall_by_attack_type"]
beh: dict = {}
for at, frac in rba.items():
    if at.startswith("cov_"):
        continue
    t = ATTACK_TACTIC.get(at)
    if t is None:
        continue
    h, n = map(int, frac.split("/"))
    a = beh.setdefault(t, [0, 0, []])
    a[0] += h
    a[1] += n
    a[2].append(f"{at} {frac}")
perim_rec = r["perimeter"]["backtest"]["recall_by_tactic"]

# depth worlds by tactic
dw: dict = {}


def add_depth(tactic, fired, surfaced, n, label):
    a = dw.setdefault(tactic, {})
    b = a.setdefault(label, [0, 0, 0])
    b[0] += fired
    b[1] += surfaced
    b[2] += n


for v in r["depth_world"]["per_variant"]:
    add_depth(TACTIC_OF_DEPTH[v["sub"]], int(v["fired"]), int(v["surfaced"]), 1, "exec_cred")
for v in r["impair_world"]["per_variant"]:
    add_depth("Impair Defenses", int(v["fired"]), int(v["surfaced"]), 1, "impair")
for v in r["cov_world"]["per_variant"]:
    add_depth(TACTIC_OF_COV[v["sub"]], int(v["fired"]), int(v["surfaced"]), 1, "cov")
for v in r["depth4_world"]["per_variant"]:
    add_depth(v["tactic"], int(v["fired"]), int(v["surfaced"]), 1, "depth4")
if nob:
    for v in nob["per_variant"]:
        add_depth(v["tactic"], int(v["fired"]), int(v["surfaced"]), 1, "depth4 no-bundle")

pdet = r["backtest"]["per_detector"]
rows = []
for t, _tid, _techs, _subs in TACTICS:
    ep = sorted(d for d, v in DETECTORS.items() if v[1] == t)
    pe = sorted(d["id"] for d in _det_table() if perim_tactic(d) == t)
    ag = sorted(n for n, d in agnostic.DETECTORS.items() if d["tactic"] == t)
    claimed = sum(1 for tt, _s in pairs if tt == t)
    precs = [pdet[d]["precision"] for d in ep if d in pdet and pdet[d]["fired"] > 0]
    b = beh.get(t)
    rows.append({
        "tactic": t, "endpoint": len(ep), "perimeter": len(pe), "agnostic": len(ag),
        "pairs": f"{claimed}/{PER_TACTIC_SUBS[t]}",
        "scored_recall": f"{b[0]}/{b[1]}" if b else "-",
        "scored_detail": b[2] if b else [],
        "perimeter_recall": perim_rec.get(t, "-"),
        "depth": {k: f"{v[0]}/{v[2]} fired, {v[1]}/{v[2]} surfaced" for k, v in sorted(dw.get(t, {}).items())},
        "det_precision": (f"min {min(precs):.2f}, median {statistics.median(precs):.2f} (n={len(precs)})"
                          if precs else "-"),
    })

total = sum(int(x["pairs"].split("/")[0]) for x in rows)
print(json.dumps({"rows": rows, "pairs_total": f"{total}/{sum(PER_TACTIC_SUBS.values())}",
                  "results_hash": r["results_hash_excl_wallclock"]}, indent=1))

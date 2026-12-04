"""Content self-check for the Credential Access draft (no world, no measurement):
every sample matches its own regex through the same command-line views the core
uses; no twin matches any regex; cross-matches inside this table and against
the existing depth4 tables are listed. usage: python depth6_selfcheck.py <code_root>"""
import re
import runpy
import sys

sys.path.insert(0, sys.argv[1])
from umbra_core import depth4  # noqa: E402
from umbra_core.cmdline import cmdline_views  # noqa: E402

d = runpy.run_path(r"C:\Users\okori\umbra\tools_local\depth6_credaccess.py")
V, T, S = d["VARIANTS"], d["TWINS"], d["SKIPPED"]
rx = {(sub, vid): re.compile(p, re.I) for sub, rows in V.items() for vid, _s, p, _t in rows}
existing = []
for tactic, (tv, _tt) in depth4.TACTIC_TABLES.items():
    for sub, rows in tv.items():
        for row in rows:
            existing.append((tactic, sub, row[0], re.compile(row[2], re.I)))


def hits(cmd, table):
    views = cmdline_views(cmd)
    return sorted({k for k, r in table.items() if any(r.search(v) for v in views)})


problems = []
n_var = 0
for sub, rows in V.items():
    if len(rows) < 2:
        problems.append(f"{sub}: only {len(rows)} variant(s)")
    for vid, sample, _p, _t in rows:
        n_var += 1
        h = hits(sample, rx)
        if (sub, vid) not in h:
            problems.append(f"{sub}/{vid}: sample does not match its own regex")
        other = [k for k in h if k[0] != sub]
        if other:
            problems.append(f"{sub}/{vid}: also matches {other}")
        ex = [(t, s, v) for t, s, v, r in existing if any(r.search(x) for x in cmdline_views(sample))]
        if ex:
            problems.append(f"{sub}/{vid}: matches existing depth4 content {ex}")
n_twin = 0
for sub, rows in T.items():
    for tid, sample, _why in rows:
        n_twin += 1
        h = hits(sample, rx)
        if h:
            problems.append(f"TWIN {sub}/{tid} matches {h}")
        ex = [(t, s, v) for t, s, v, r in existing if any(r.search(x) for x in cmdline_views(sample))]
        if ex:
            problems.append(f"TWIN {sub}/{tid} matches existing depth4 content {ex}")
missing_twins = sorted(set(V) - set(T))
scope = set(V) | set(S)
print(f"subs with variants {len(V)}, variants {n_var}, twins {n_twin}, skipped {len(S)}, in scope {len(scope)}")
print("subs without twins:", missing_twins)
print("problems:", len(problems))
for p in problems:
    print("  ", p)

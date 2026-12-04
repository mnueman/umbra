"""Per-section stable hashes of a results.json, to localize hash differences.

usage: python -I section_hashes.py <code_root> results_a.json [results_b.json]
Uses run._stable_view from the tree at <code_root> so the rule matches the
official results hash.
"""
import hashlib
import json
import sys

sys.path.insert(0, sys.argv[1])
from umbra_val.run import _stable_view  # noqa: E402


def h(o):
    return hashlib.sha256(json.dumps(_stable_view(o), sort_keys=True,
                                     default=str).encode()).hexdigest()[:12]


def leaves(o, p=""):
    """Yield (path, value) for every leaf, stable-view applied."""
    if isinstance(o, dict):
        for k in sorted(o, key=str):
            yield from leaves(o[k], f"{p}/{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from leaves(v, f"{p}[{i}]")
    else:
        yield p, o


files = sys.argv[2:]
rs = [json.load(open(f)) for f in files]
for r in rs:
    r.pop("results_hash_excl_wallclock", None)
    r.pop("results_hash_rule", None)
keys = sorted(set().union(*[set(r) for r in rs]))
diff_keys = []
for k in keys:
    hs = [h(r.get(k)) for r in rs]
    mark = "" if len(set(hs)) == 1 else "  <-- DIFF"
    if mark:
        diff_keys.append(k)
    print(f"{k:45s} {' '.join(hs)}{mark}")
if len(rs) == 2:
    for k in diff_keys:
        a = dict(leaves(_stable_view(rs[0].get(k))))
        b = dict(leaves(_stable_view(rs[1].get(k))))
        diffs = [(p, a.get(p), b.get(p)) for p in sorted(set(a) | set(b))
                 if a.get(p) != b.get(p)]
        print(f"\n== {k}: {len(diffs)} differing leaves")
        for d in diffs[:15]:
            print("  ", d)

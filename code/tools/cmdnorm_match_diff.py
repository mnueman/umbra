"""P-CMDNORM: for every record whose command line has a non-raw view, does
any rule module's output differ between raw-only matching (pre-v14) and
the shared views? usage: python -I tools/cmdnorm_match_diff.py <code_root>"""
import json
import sys

sys.path.insert(0, sys.argv[1])
from umbra_core import depth4, exec_cred, impair, lsass_tool  # noqa: E402
from umbra_core.cmdline import cmdline_views  # noqa: E402
from umbra_val.config import DEFAULT  # noqa: E402
from umbra_val.cov1517 import cov_world  # noqa: E402
from umbra_val.depth4 import depth4_world, world_plan  # noqa: E402
from umbra_val.exec_cred import depth_world, twin_worlds  # noqa: E402
from umbra_val.impair import impair_world  # noqa: E402


def raw_only(cmd):
    out = {}
    out["exec"] = sorted({s for s, _v, rx, _t in exec_cred.EXEC_RULES if rx.search(cmd)})
    out["cred"] = sorted({s for s, _v, rx, _t in exec_cred.CRED_RULES if rx.search(cmd)})
    n = impair.normalise(cmd)
    out["impair"] = sorted({s for s, _v, rx, _t in impair.IMPAIR_RULES if rx.search(n)})
    ln = lsass_tool.normalise(cmd)
    out["lsass"] = next((v for v, rx in lsass_tool.LSASS_TOOL_RULES if rx.search(ln)), "")
    for t in sorted(depth4.TACTIC_TABLES):
        out[t] = sorted({s for s, _v, rx in depth4.RULES[t] if rx.search(cmd)})
    return out


def with_views(cmd):
    out = {}
    out["exec"] = exec_cred.match_subs(exec_cred.EXEC_RULES, cmd)
    out["cred"] = exec_cred.match_subs(exec_cred.CRED_RULES, cmd)
    out["impair"] = sorted({v.split(":")[0] for v in impair.impair_variant(cmd)})
    out["lsass"] = lsass_tool.tool_variant(cmd)
    for t in sorted(depth4.TACTIC_TABLES):
        out[t] = depth4.match_subs(t, cmd)
    return out


worlds = list(twin_worlds(DEFAULT))
worlds.append(("exec_cred_depth", depth_world(DEFAULT)[0]))
worlds.append(("impair", impair_world(DEFAULT)[0]))
worlds.append(("cov", cov_world(DEFAULT)[0]))
for tactic, part, subs in world_plan():
    worlds.append((f"depth4:{tactic}#{part}", depth4_world(DEFAULT, tactic, part, subs)[0]))
diffs, checked = [], 0
for name, recs in worlds:
    for r in recs:
        if r.cmdline and len(cmdline_views(r.cmdline)) > 1:
            checked += 1
            a, b = raw_only(r.cmdline), with_views(r.cmdline)
            if a != b:
                diffs.append({"world": name, "key": f"{r.user_id}:{r.day}",
                              "known_bad": r.known_bad, "attack_type": r.attack_type,
                              "cmd": r.cmdline[:90],
                              "changed": {k: (a[k], b[k]) for k in a if a[k] != b[k]}})
print(json.dumps({"records_with_extra_views": checked, "records_whose_matches_change": len(diffs),
                  "diffs": diffs}, indent=1))

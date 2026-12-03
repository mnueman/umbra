"""P-CMDNORM criterion 2, direct form: on every world, does any record's
command line have a view other than its raw text? If none does, the shared
views cannot change a single rule match on the synthetic worlds.
usage: python -I tools/cmdnorm_world_check.py <code_root>"""
import json
import sys

sys.path.insert(0, sys.argv[1])
from umbra_core.cmdline import cmdline_views  # noqa: E402
from umbra_val.config import DEFAULT  # noqa: E402
from umbra_val.cov1517 import cov_world  # noqa: E402
from umbra_val.depth4 import depth4_world, world_plan  # noqa: E402
from umbra_val.exec_cred import depth_world, twin_worlds  # noqa: E402
from umbra_val.impair import impair_world  # noqa: E402

worlds = list(twin_worlds(DEFAULT))
worlds.append(("exec_cred_depth", depth_world(DEFAULT)[0]))
worlds.append(("impair", impair_world(DEFAULT)[0]))
worlds.append(("cov", cov_world(DEFAULT)[0]))
for tactic, part, subs in world_plan():
    worlds.append((f"depth4:{tactic}#{part}", depth4_world(DEFAULT, tactic, part, subs)[0]))
out = {}
for name, recs in worlds:
    extra = [(r.user_id, r.day, r.cmdline[:80]) for r in recs
             if r.cmdline and len(cmdline_views(r.cmdline)) > 1]
    out[name] = {"records": len(recs), "with_extra_views": len(extra), "examples": extra[:3]}
print(json.dumps(out, indent=1))
print("TOTAL records with a non-raw view:", sum(v["with_extra_views"] for v in out.values()))

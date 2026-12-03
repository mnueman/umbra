"""Usage: python3 tools/diag/source_scope_worlds.py . 20261131 20261201 20261202 20261203"""
import sys, json, subprocess
from dataclasses import replace
sys.path.insert(0, sys.argv[1])
import umbra_val.config as C
seeds = [int(x) for x in sys.argv[2:]]
import os
SCOPE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'source_scope.py')
out = {}
for sd in seeds:
    C.DEFAULT = replace(C.DEFAULT, seed=sd)
    import importlib, runpy
    res = subprocess.run([sys.executable, "-c", f"""
import sys, json
from dataclasses import replace
sys.path.insert(0, {sys.argv[1]!r})
import umbra_val.config as C
C.DEFAULT = replace(C.DEFAULT, seed={sd})
sys.argv = ['x', {sys.argv[1]!r}]
exec(open({SCOPE!r}).read().replace('from umbra_val.config import DEFAULT as cfg', 'cfg = C.DEFAULT'))
"""], capture_output=True, text=True)
    out[sd] = json.loads(res.stdout.strip().splitlines()[-1])
    print(sd, {k: (v["recall_entity"], v["precision_day"], v["cases_per_day"]) for k, v in out[sd].items()}, flush=True)
print(json.dumps(out, sort_keys=True))

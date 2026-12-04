"""Print perimeter results_hash for the scored and holdout seeds (run from a code/ dir)."""
import sys
sys.path.insert(0, ".")
from umbra_val.perimeter import run_world, results_hash
for s in (20261130, 20261201, 20261202, 20261203):
    r = run_world(s)
    print(s, results_hash(r)[:16], "cases", len(r["cases"]))

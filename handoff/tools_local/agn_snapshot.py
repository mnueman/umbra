import sys, json
sys.path.insert(0, sys.argv[1])
from umbra_val.agnostic_eval import evaluate_all
r = evaluate_all()
json.dump(r, open(sys.argv[2], "w"), indent=1, sort_keys=True, default=str)
print("eval hash", r["hash"][:16])

import json, sys
sys.path.insert(0, ".")
from umbra_val.agnostic_eval import evaluate_all
r = evaluate_all(20261205)
out = {n: {k: v[k] for k in ("precision_case", "recall_case", "recall_detector", "cases", "rule_fires_off_label", "evasive_caught")} for n, v in r["results"].items()}
json.dump(out, open(sys.argv[1], "w"), indent=1, sort_keys=True)
print(json.dumps(out, sort_keys=True))

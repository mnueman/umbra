import sys, json
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT
from umbra_val.exec_cred import twin_worlds
from umbra_val.depth4 import measure
m = measure(DEFAULT, bundle=False, worlds=twin_worlds(DEFAULT))
json.dump(m, open(sys.argv[2], "w"), indent=1, default=str, sort_keys=True)
print("no-bundle: fired", m["variant_fired"], "surfaced", m["variant_surfaced"], "c3", m["variant_c3"], "of", m["variants_injected"], "claims", len(m["claims"]))
print("claims_by_tactic", {t: len(v) for t, v in m["claims_by_tactic"].items()})

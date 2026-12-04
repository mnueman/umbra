import sys, json, time
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT
from umbra_val.exec_cred import twin_worlds
from umbra_val.depth4 import measure, evasion_table
t = time.time()
w = twin_worlds(DEFAULT)
m = measure(DEFAULT, worlds=w)
m["evasion"] = evasion_table()
m["seconds"] = round(time.time() - t, 1)
json.dump(m, open(sys.argv[2], "w"), indent=1, default=str, sort_keys=True)
print("claims", len(m["claims"]), m["claims_by_tactic"])
print("fired/surfaced/c3", m["variant_fired"], m["variant_surfaced"], m["variant_c3"], "of", m["variants_injected"])
print("dropped", m["dropped_by_rule"]); print("first pass benign", {k: v for k, v in m["first_pass_benign_fires_by_sub"].items() if v})
print("twin", m["twin_test"]["benign_fires"], "pass", m["twin_test"]["pass"], "non_vacuous", m["twin_test"]["non_vacuous"], "planted", m["twin_test"]["planted_twins"])
print("backtest", m["backtest"]); print("cross", m["cross_fire"]); print("reverse", m["reverse_cross_fire"])
print("not claimed:", {s: {k: v[k] for k in ('variants','fired','surfaced','c3','twins','dropped')} for s, v in m["per_sub"].items() if not v["claimed"]})
print("evasions", m["evasion"]["evades"], "as expected", m["evasion"]["all_as_expected"], "sec", m["seconds"])

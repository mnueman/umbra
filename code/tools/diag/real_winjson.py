"""A public Windows attack dataset through the raw path (v10, Claude).
Usage: python3 tools/diag/real_winjson.py <tree> <flat json file> <year>
Input used Dec 2: OTRF Security-Datasets atomic/windows/credential_access/
host/empire_mimikatz_logonpasswords.zip (one JSON file, 6,026 events).
Reports parse share, onboarding, every lsass handle with its access mask,
rule hits and the aggregated entity-days. One labelled attack, no
benign population: nothing here is a precision number."""
import sys, json
sys.path.insert(0, sys.argv[1])
from collections import Counter
from umbra_val import ocsf
t = open(sys.argv[2]).read()
year = int(sys.argv[3])
norm = ocsf.normalise(t, year)
ob = ocsf.onboard(t, year)
ur = ocsf.unparsed_report(t, year)
acc = [[e["process"], e["granted_access"], ocsf.lsass_read(e["granted_access"])]
       for e in norm["events"] if e.get("activity") == "open" and e.get("target_process") == "lsass.exe"]
print(json.dumps({"lines": norm["lines"], "unparsed": len(norm["unparsed_lines"]),
                  "classes": dict(sorted(Counter(str(e["class_uid"]) for e in norm["events"]).items())),
                  "endpoint_detectors": ob["detectors_runnable"], "sub_pairs": ob["sub_pairs_supported"],
                  "top_unparsed": ur["top_unparsed_shapes"][:3],
                  "lsass_handles": acc, "rule_hits": ocsf.rule_pass(norm["events"]),
                  "entity_days": ocsf.aggregate(norm["events"])}, indent=1, default=str))

"""Real public auth logs through the raw path (v10, Claude). Usage:
python3 tools/diag/real_auth.py <tree> <log file>...  Inputs used Dec 2:
loghub (github.com/logpai/loghub) OpenSSH/OpenSSH_2k.log and
Linux/Linux_2k.log. Reports parse share, unparsed shapes, and per source
IP failures and distinct accounts. No labels exist: nothing here is a
recall or precision number."""
import sys, json
sys.path.insert(0, sys.argv[1])
from collections import defaultdict
from umbra_val import ocsf
for path in sys.argv[2:]:
    t = open(path, errors="replace").read()
    norm = ocsf.normalise(t, 2026)
    ur = ocsf.unparsed_report(t, 2026)
    src = defaultdict(lambda: [0, set()])
    for e in norm["events"]:
        if e["class_uid"] == 3002 and e.get("status") == "failure":
            src[e["src_ip"]][0] += 1
            src[e["src_ip"]][1].add(e["user"])
    agg = ocsf.aggregate(norm["events"])
    print(json.dumps({"file": path.rsplit("/", 1)[-1], "lines": norm["lines"],
                      "unparsed": len(norm["unparsed_lines"]), "events": len(norm["events"]),
                      "top_unparsed": ur["top_unparsed_shapes"][:3],
                      "sources": len(src),
                      "top_sources": sorted([[ip, n, len(u)] for ip, (n, u) in src.items()],
                                            key=lambda x: (-x[1], x[0]))[:5],
                      "user_entity_days": len(agg),
                      "max_failed_per_entity_day": max(r.get("failed_logons", 0) for r in agg.values())},
                     indent=1))

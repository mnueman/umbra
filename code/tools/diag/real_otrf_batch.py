"""Many public OTRF Security-Datasets captures through the raw path
(v10, Claude). Usage: python3 tools/diag/real_otrf_batch.py <tree> <json>...
Per capture: lines, unparsed, endpoint detectors runnable, lsass handles
(source process, mask, counted), rule hits (detector, sub, count), and
the aggregated entity-days with a non-zero lsass_access / persist /
execution count. One attack per capture, no benign population: counts."""
import sys, json, re
sys.path.insert(0, sys.argv[1])
from collections import Counter
from umbra_val import ocsf
out = {}
for path in sys.argv[2:]:
    t = open(path, errors="replace").read()
    yr = int(re.search(r'"@timestamp":\s*"(\d{4})', t).group(1)) if re.search(r'"@timestamp":\s*"(\d{4})', t) else 2020
    norm = ocsf.normalise(t, yr)
    ob = ocsf.onboard(t, yr)
    acc = Counter((e["process"], e["granted_access"], ocsf.lsass_read(e["granted_access"]))
                  for e in norm["events"] if e.get("activity") == "open" and e.get("target_process") == "lsass.exe")
    hits = Counter((h["detector"], h["sub"]) for h in ocsf.rule_pass(norm["events"]))
    agg = ocsf.aggregate(norm["events"])
    keep = {k: v for k, v in agg.items() if v.get("lsass_access") or v.get("persist_events") or v.get("proc_execs")}
    out[path.rsplit("/", 1)[-1][:-5]] = {
        "lines": norm["lines"], "unparsed": len(norm["unparsed_lines"]),
        "endpoint_detectors": ob["detectors_runnable"],
        "top_unparsed": [u["shape"][:90] + " x" + str(u["lines"]) for u in ocsf.unparsed_report(t, yr)["top_unparsed_shapes"][:3]],
        "lsass_handles": [f"{p} {m} {'READ' if r else 'no-read'} x{c}" for (p, m, r), c in sorted(acc.items())],
        "rule_hits": [f"{d} {s} x{c}" for (d, s), c in sorted(hits.items())],
        "entity_days": keep}
print(json.dumps(out, indent=1, sort_keys=True))

"""End-to-end from raw lines: every scored-world DayRecord (train and
test) is rendered as raw ECS JSON, re-ingested by ocsf.normalise and
aggregated; the 14 round-tripped fields are replaced by the ingest
path's values, and the scored pipeline is run on the rebuilt records.
Fields the raw path cannot yet produce keep the generator's values
(listed). Diagnostic, not scored."""
import sys, json, time
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.ocsf import aggregate, normalise
from umbra_val.roundtrip import NOT_ROUNDTRIPPED, ROUNDTRIP_FIELDS, _day_iso, render_ecs
from umbra_val.validate import backtest, score_all
t0 = time.time()
_e, recs, reg = generate(cfg)
base = backtest(score_all(recs, reg, cfg), recs, cfg)
lines = unparsed = changed = 0
for i in range(0, len(recs), 500):
    chunk = recs[i:i + 500]
    raw = [ln for r in chunk for ln in render_ecs(r)]
    norm = normalise("\n".join(raw))
    lines += norm["lines"]; unparsed += len(norm["unparsed_lines"])
    agg = aggregate(norm["events"])
    for r in chunk:
        g = agg.get(f"{r.user_id}|{_day_iso(r.day)}", {})
        new = {"logons": g.get("logons", 0) - g.get("failed_logons", 0) - g.get("rdp_logons", 0),
               "failed_logons": g.get("failed_logons", 0), "rdp_logons": g.get("rdp_logons", 0),
               "proc_execs": g.get("proc_execs", 0), "powershell": g.get("powershell", 0),
               "lsass_access": bool(g.get("lsass_access", 0)),
               "off_hours_logons": g.get("off_hours_logons", 0),
               "distinct_egress_dests": g.get("distinct_egress_dests", 0),
               "egress_mb": g.get("egress_bytes", 0) / 1_000_000,
               **{k: g.get(k, 0) for k in ("file_reads", "file_mods", "archive_events",
                                           "persist_events", "cloud_api_calls", "distinct_apis")}}
        for k, v in new.items():
            old = getattr(r, k)
            if (round(float(old), 6) if isinstance(old, float) else old) != (round(float(v), 6) if isinstance(v, float) else v):
                changed += 1
            setattr(r, k, type(old)(v) if not isinstance(old, bool) else bool(v))
raw_bt = backtest(score_all(recs, reg, cfg), recs, cfg)
keys = ("cases", "cases_per_day", "precision_day", "recall_entity", "recall_day", "false_benign")
print(json.dumps({"records": len(recs), "raw_lines": lines, "unparsed": unparsed,
                  "field_values_changed": changed, "fields_from_raw": list(ROUNDTRIP_FIELDS),
                  "not_from_raw": list(NOT_ROUNDTRIPPED),
                  "generator_records": {k: base[k] for k in keys},
                  "rebuilt_from_raw": {k: raw_bt[k] for k in keys},
                  "seconds": round(time.time() - t0, 1)}, sort_keys=True))

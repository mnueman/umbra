"""v1.0: the SRE intake on metric / log formats it has never seen:
CloudWatch CSV (vendor prefixes, 5xx counter, seconds), Datadog JSON
(nanosecond durations), logfmt, slash dates. Synthetic, seeded."""
import json
import random
from datetime import datetime, timedelta, timezone

from umbra_platform.packs.reliability import intake as RI
rng = random.Random(1); T0 = datetime(2026, 11, 2, tzinfo=timezone.utc)
ts = [T0 + timedelta(minutes=7 * i) for i in range(400)]
svcs = ["checkout", "billing", "search"]
fmts = {
 "cloudwatch_csv": "Timestamp,ServiceName,RequestCount,HTTPCode_Target_5XX_Count,TargetResponseTime\n" + "\n".join(
     f"{t:%Y-%m-%dT%H:%M:%SZ},{rng.choice(svcs)},{rng.randint(50,900)},{rng.randint(0,5)},{rng.random():.3f}" for t in ts),
 "datadog_json": "\n".join(json.dumps({"timestamp": int(t.timestamp()*1000), "service": rng.choice(svcs),
     "http": {"status_code": rng.choice([200,200,200,500])}, "duration": rng.randint(10**6, 10**9), "status": "info"}) for t in ts),
 "logfmt_app": "\n".join(f'time={t:%Y-%m-%dT%H:%M:%SZ} level={rng.choice(["info","info","error"])} app={rng.choice(svcs)} '
     f'msg="request done" status={rng.choice([200,500])} duration_ms={rng.randint(5,900)}' for t in ts),
 "slash_dates_csv": "when,svc,status,elapsed_ms\n" + "\n".join(
     f"{t:%m/%d/%Y %H:%M:%S},{rng.choice(svcs)},{rng.choice([200,503])},{rng.randint(5,900)}" for t in ts),
}

EXPECT = {
    "cloudwatch_csv": {"Timestamp": "time", "ServiceName": "service", "RequestCount": "requests",
                       "HTTPCode_Target_5XX_Count": "errors", "TargetResponseTime": "latency_s"},
    "datadog_json": {"timestamp": "time", "service": "service", "http.status_code": "status",
                     "duration": "latency_ns"},
    "logfmt_app": {"time": "time", "app": "service", "status": "status", "duration_ms": "latency_ms"},
    "slash_dates_csv": {"when": "time", "svc": "service", "status": "status", "elapsed_ms": "latency_ms"},
}


def test_unknown_sre_formats_map_and_produce_rows():
    for name, text in fmts.items():
        m = RI.scan(text, name)
        for k, role in EXPECT[name].items():
            assert m["roles"].get(k) == role, (name, k, m["roles"])
        got = RI.apply([(text, m, m["sha256"])], "2026-10-26")
        assert not got["refused"] and len(got["rows"]) >= 3, (name, got["refused"])
    assert "duration" in RI.scan(fmts["datadog_json"], "d")["unit_notes"]       # the unit guess is visible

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
                       "HTTPCode_Target_5XX_Count": "errors"},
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
    cw = RI.scan(fmts["cloudwatch_csv"], "c")      # 0.x latencies: ms or s? never guessed, said so
    assert "TargetResponseTime" not in cw["roles"] and "unit unknown" in cw["unit_notes"]["TargetResponseTime"]


# ---- network group (network-intake-1.1.0)
DEVS = ["core-sw1", "edge-r1", "dist-sw4"]
NET_FMTS = {
 "juniper_syslog": "\n".join(f"{t:%b %d %H:%M:%S} {rng.choice(DEVS)} mib2d[1834]: SNMP_TRAP_LINK_DOWN: ifIndex 5{rng.randint(10,99)}, ifAdminStatus up(1), ifOperStatus down(2), ifName ge-0/0/{rng.randint(0,47)}" if rng.random() < 0.2 else f"{t:%b %d %H:%M:%S} {rng.choice(DEVS)} sshd[2211]: Accepted publickey for netops from 10.0.0.5 port 52211 ssh2" for t in ts),
 "mikrotik_syslog": "\n".join(f"{t:%b %d %H:%M:%S} {rng.choice(DEVS)} interface,info ether{rng.randint(1,24)} link down" if rng.random() < 0.2 else f"{t:%b %d %H:%M:%S} {rng.choice(DEVS)} system,info,account user admin logged in from 10.0.0.9 via ssh" for t in ts),
 "ifcounters_csv": "timestamp,sysName,ifName,ifHCInOctetsUtilPct,ifInErrorsRatio,ifOutDiscardsRatio\n" + "\n".join(
     f"{t:%Y-%m-%dT%H:%M:%SZ},{rng.choice(DEVS)},Gi0/{rng.randint(1,48)},{rng.uniform(1,95):.1f},{rng.uniform(0,0.002):.5f},{rng.uniform(0,0.001):.5f}" for t in ts),
 "probe_json": "\n".join('{"ts": "%s", "target_device": "%s", "rtt_avg_ms": %.2f, "loss_pct": %.1f}' % (t.strftime("%Y-%m-%dT%H:%M:%SZ"), rng.choice(DEVS), rng.uniform(1, 40), rng.choice([0, 0, 0, 2.5])) for t in ts),
}
NET_EXPECT = {"juniper_syslog": {"flaps"}, "mikrotik_syslog": {"flaps"},
              "ifcounters_csv": {"util_p95", "err_ratio", "discard_ratio"}, "probe_json": {"latency_ms"}}


def test_unknown_network_formats_yield_measures():
    from umbra_platform.packs.network import intake as NI
    for name, text in NET_FMTS.items():
        m = NI.scan(text, name)
        rows = NI.apply([(text, m, m["sha256"])], "2026-10-26")["rows"]
        got = {k for r in rows for k in r if k not in ("device", "day")}
        assert NET_EXPECT[name] <= got, (name, m["roles"], got)


def test_code_pack_says_which_languages_it_cannot_read():
    from umbra_platform import api
    changes = [{"id": f"c{i}", "repo": "r", "author": "a", "time": f"2026-11-{i % 28 + 1:02d}T10:00:00Z",
                "files": [{"path": "lib/app.ex", "added": ["System.cmd(x)"], "removed": []},
                          {"path": "src/main.py", "added": ["print(1)"], "removed": []}]} for i in range(40)]
    out = api.run(["code"], [], "2026-10-26", changes=changes, languages={"r": ["python", "elixir"]})
    notes = " ".join(out.manifest.notes)
    assert "no language profile for ['elixir']" in notes and ".ex 40" in notes and ".py" not in notes

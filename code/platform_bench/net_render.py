"""PREREG-PLATFORM-P6 bench: the network world's rows rendered as raw logs
in 3 layouts, each with a telemetry source and an event source:
  json:  JSON telemetry (OpenTelemetry-like names) + JSON events (message)
  csv:   CSV telemetry + Cisco-style syslog
  kv:    key=value telemetry (snmp_exporter-like names) + Juniper/Arista-style syslog
Gauges: 24 hourly samples, the day's value in one hour, lower in the rest
(intake takes the max). DNS counters split exactly over 24 hours. Events:
one "down" line (plus its "up" line, which is not a down transition) per
flap, one adjacency-down line per BGP drop, one config line per change.
"""
from __future__ import annotations

import json
from datetime import date, timedelta

BASE_DATE = "2026-11-02"
LAYOUTS = ("json", "csv", "kv")
KEYS = {
    "json": {"time": "@timestamp", "device": "host.name", "util_p95": "util_p95", "err_ratio": "if.error_ratio",
             "discard_ratio": "if.discard_ratio", "conntrack_frac": "conntrack.usage", "latency_ms": "probe.latency_ms",
             "dns_queries": "dns.queries", "dns_servfail": "dns.servfail"},
    "csv": {"time": "timestamp", "device": "device", "util_p95": "utilization", "err_ratio": "error_ratio",
            "discard_ratio": "discard_ratio", "conntrack_frac": "session_table_usage", "latency_ms": "rtt_ms",
            "dns_queries": "query_count", "dns_servfail": "servfail_count"},
    "kv": {"time": "ts", "device": "sysname", "util_p95": "ifhc_util_p95", "err_ratio": "if_error_ratio",
           "discard_ratio": "if_discard_ratio", "conntrack_frac": "nf_conntrack_ratio", "latency_ms": "latency_ms",
           "dns_queries": "dns_queries", "dns_servfail": "rcode_servfail"},
}
GAUGE_F = ("util_p95", "err_ratio", "discard_ratio", "conntrack_frac", "latency_ms")
_MON = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _ts(d, h, m=0, s=0):
    dt = date.fromisoformat(BASE_DATE) + timedelta(days=d)
    return f"{dt.isoformat()}T{h:02d}:{m:02d}:{s:02d}Z"


def _syslog(d, h, m, s, host, msg):
    dt = date.fromisoformat(BASE_DATE) + timedelta(days=d)
    return f"<189>{_MON[dt.month - 1]} {dt.day:2d} {h:02d}:{m:02d}:{s:02d} {host} {msg}"


def _split(n, parts=24):
    q, r = divmod(int(n), parts)
    return [q + (1 if h < r else 0) for h in range(parts)]


def render(rows: list, layout: str) -> dict:
    K = KEYS[layout]
    cols = ["time", "device"] + list(GAUGE_F) + ["dns_queries", "dns_servfail"]
    tel = [",".join(K[c] for c in cols)] if layout == "csv" else []
    ev = []
    for r in sorted(rows, key=lambda r: (r["day"], r["device"])):
        d, dev = r["day"], r["device"]
        q = _split(r["dns_queries"]) if "dns_queries" in r else None
        sf = _split(r["dns_servfail"]) if "dns_servfail" in r else None
        for h in range(24):
            v = {"time": _ts(d, h), "device": dev}
            for f in GAUGE_F:
                if f in r:
                    v[f] = r[f] if h == 15 else round(r[f] * (0.5 + 0.01 * h), 9)
            if q:
                v["dns_queries"], v["dns_servfail"] = q[h], sf[h]
            if layout == "json":
                tel.append(json.dumps({K[k]: x for k, x in v.items()}))
            elif layout == "csv":
                tel.append(",".join("" if v.get(c) is None else str(v[c]) for c in cols))
            else:
                tel.append(" ".join(f"{K[k]}={x}" for k, x in v.items()))
        msgs = []
        for i in range(r.get("flaps", 0)):
            msgs.append({"json": "Interface Gi0/1 link down", "csv": "%LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down",
                         "kv": "SNMP_TRAP_LINK_DOWN: ifIndex 517, ifAdminStatus up(1), ifOperStatus down(2), ifName ge-0/0/1"}[layout])
            msgs.append({"json": "Interface Gi0/1 link up", "csv": "%LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up",
                         "kv": "SNMP_TRAP_LINK_UP: ifIndex 517, ifAdminStatus up(1), ifOperStatus up(1), ifName ge-0/0/1"}[layout])
        for i in range(r.get("bgp_drops", 0)):
            msgs.append({"json": "BGP neighbor 192.0.2.1 down: hold time expired",
                         "csv": "%BGP-5-ADJCHANGE: neighbor 192.0.2.1 Down BGP Notification sent",
                         "kv": "bgp_peer 192.0.2.1 (External AS 64500): state changed from Established to Idle"}[layout])
        for i in range(r.get("config_changes", 0)):
            msgs.append({"json": "configuration changed by netops via api",
                         "csv": "%SYS-5-CONFIG_I: Configured from console by netops on vty0",
                         "kv": "UI_COMMIT: User 'netops' requested 'commit' operation"}[layout])
        for i, msg in enumerate(msgs):
            mm, ss = divmod(i, 60)
            if layout == "json":
                ev.append(json.dumps({"time": _ts(d, 9, mm % 60, ss), "device": dev, "message": msg}))
            else:
                ev.append(_syslog(d, 9, mm % 60, ss, dev, msg))
    return {"telemetry": "\n".join(tel) + "\n", "events": "\n".join(ev) + "\n" if ev else ""}

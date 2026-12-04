"""The network (NetOps) health pack (PREREG-PLATFORM-P6) on the platform core.

Entity: the device, one record per device per day. Rows come from any
source (packs/network/intake.py turns raw telemetry, device syslog and
DNS logs into these rows). A measurement a source does not carry stays
ABSENT: the detectors that read it do not run. Families: ERR, SAT, FLAP,
ROUTE, DNS, LAT, CHG. Gate: 2 or more families.

Context (the change calendar, like the security change-ticket registry):
a ticketed device-day's config change and up to one interface flap are
planned work and do not count; errors, saturation, routing and DNS
signals on that day still do.
"""
from __future__ import annotations

from collections import defaultdict

from ...core.spec import DetectorSpec, GateSpec, PackSpec, Record, ScoringSpec

PACK_VERSION = "network-0.1.0"
PLANNED_FLAPS = 1


def assemble(rows: list, maintenance=(), train_days: int = 30, n_days: int = 60) -> dict:
    from ...core.sanitize import sanitize_rows
    san = {}
    rows = sanitize_rows(rows, "device", report=san, numeric=("util_p95", "err_ratio", "discard_ratio", "conntrack_frac", "latency_ms",
                                          "dns_queries", "dns_servfail", "flaps", "bgp_drops", "config_changes"))
    maint = set()
    for m in maintenance or ():
        try:
            maint.add((str(m[0]), int(m[1])))
        except (TypeError, ValueError, IndexError, OverflowError):
            san["maintenance_dropped"] = san.get("maintenance_dropped", 0) + 1
            continue
    recs = []
    for r in rows:
        day = int(r["day"])
        if not 0 <= day < n_days:
            continue
        dev = str(r["device"])
        f = {}

        def has(k):
            return r.get(k) is not None
        if has("err_ratio"):
            f["err"] = float(r["err_ratio"])
        if has("discard_ratio"):
            f["discard"] = float(r["discard_ratio"])
        if has("util_p95"):
            f["util"] = float(r["util_p95"])
        if has("conntrack_frac"):
            f["ct"] = float(r["conntrack_frac"])
        if has("flaps"):
            fl = int(r["flaps"])
            f["flaps"] = max(0, fl - PLANNED_FLAPS) if (dev, day) in maint else fl
        if has("bgp_drops"):
            f["bgp"] = int(r["bgp_drops"])
        if has("dns_queries") and has("dns_servfail"):
            f["servfail"] = int(r["dns_servfail"]) / max(1, int(r["dns_queries"]))
        if has("latency_ms"):
            f["lat"] = float(r["latency_ms"])
        if has("config_changes"):
            f["chg"] = 0 if (dev, day) in maint else int(r["config_changes"])
        recs.append(Record(key=f"device:{dev}", kind="device", day=day, f=f))
    recs.sort(key=lambda x: (x.day, x.key))
    return {"records": recs, "train_days": train_days, "n_days": n_days, "input_report": san}


def _det(id_, family, channel, key, label, weight=1.5, novelty=False, transform=None):
    tf = transform or (lambda x: x)
    return DetectorSpec(id=id_, family=family, channel=channel,
                        raw=lambda r, c, _k=key, _t=tf: _t(float(r.f[_k])) if _k in r.f else 0.0,
                        label=lambda r, c, _l=label: _l, kinds=("device",), weight=weight, novelty=novelty)


DETECTORS = (
    _det("N_ERR", "ERR", "telemetry", "err", "interface_errors", novelty=True),
    _det("N_DISCARD", "ERR", "telemetry", "discard", "interface_discards", novelty=True),
    _det("N_UTIL", "SAT", "telemetry", "util", "link_saturation", novelty=True),
    _det("N_CONNTRACK", "SAT", "telemetry", "ct", "conntrack_exhaustion", novelty=True),
    # flapping means repeated transitions: one up/down in a day is routine noise
    _det("N_FLAP", "FLAP", "syslog", "flaps", "interface_flapping", novelty=True,
         transform=lambda x: x if x >= 2 else 0.0),
    _det("N_BGP", "ROUTE", "syslog", "bgp", "routing_adjacency_drops"),
    _det("N_DNS", "DNS", "dns", "servfail", "dns_failures", novelty=True),
    _det("N_LAT", "LAT", "telemetry", "lat", "latency_degradation", novelty=True),
    _det("N_CHG", "CHG", "syslog", "chg", "unplanned_config_change", weight=1.0),
)


def verdict(case: dict, world: dict) -> dict:
    fams = set(case["families"])
    if fams & {"ROUTE", "DNS"} or {"SAT", "ERR"} <= fams:
        return {"verdict": "suspicious", "reason": "page", "severity": "page"}
    return {"verdict": "suspicious", "reason": "ticket", "severity": "ticket"}


def pack() -> PackSpec:
    return PackSpec(
        id="network", version=PACK_VERSION, detectors=DETECTORS,
        gate=GateSpec(t_surface=20.0, min_channels=1, channel_min_pct=0.95, min_families=2,
                      fresh_evidence=True),
        scoring=ScoringSpec(daily_budget=8, novelty_sd=3.0), context=lambda w: {},
        group_of=lambda label: "Network", verdict=verdict, entity_kinds=("device",))

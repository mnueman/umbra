"""Log-source agnostic intake for the network pack (PREREG-PLATFORM-P6).

Same discipline as the SRE intake (packs/reliability/intake.py, reused
here): any container umbra_core.infer can sniff, scan() proposes a field
-> role mapping with its sha256, apply() uses it only with that hash as
approval, absent measurements stay absent.

Record kinds:
- gauge:   utilisation, error / discard ratio, conntrack usage, latency
           (daily value = max of the day's samples: a conservative daily p95
           when the source reports per-interval p95s);
- counter: DNS queries and SERVFAIL counts (summed);
- event:   device syslog text: interface down transitions (Cisco
           %LINK-3-UPDOWN / %LINEPROTO-5-UPDOWN "changed state to down",
           Juniper SNMP_TRAP_LINK_DOWN, Arista ETH-4-INTF_DOWN...), routing
           adjacency drops (%BGP-5-ADJCHANGE ... Down, bgp_peer ... Idle,
           OSPF ... to DOWN), configuration events (%SYS-5-CONFIG_I,
           UI_COMMIT, SYS-5-CONFIG_E).
Vocabulary sources: Cisco IOS system message guide, Juniper syslog
reference, Arista EOS message reference, Prometheus snmp_exporter / node
naming, OpenTelemetry network semantic conventions.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import date

from umbra_core import infer as I

from ..reliability import intake as R

INTAKE_VERSION = "network-intake-1.1.0"   # 1.1.0: token fallback for vendor exports
_LEX = [
    ("time", R._LEX[0][1].pattern),
    ("device", r"^(device|devicename|hostname|host|router|switch|node|sysname|agenthost|observer|"
               r"dvchost|resolver|firewall)$"),
    ("util", r"^(utilp95|util|utilisation|utilization|ifutil|bandwidthutil|linkutil|ifhcutilp95)$"),
    ("err_ratio", r"^(errratio|errorratio|iferrorratio|inerrorratio|crcratio|errorrate)$"),
    ("discard_ratio", r"^(discardratio|ifdiscardratio|dropratio|discardrate)$"),
    ("conntrack", r"^(conntrackfrac|conntrackusage|sessiontableusage|nfconntrackratio|sessionsratio)$"),
    ("latency", r"^(latencyms|rttms|probelatencyms|latency|rtt|resolvelatencyms|querytimems)$"),
    ("dns_queries", r"^(dnsqueries|queries|querycount|dnsquerycount|qcount)$"),
    ("dns_servfail", r"^(dnsservfail|servfail|servfailcount|rcodeservfail)$"),
    ("message", r"^(message|msg|text|syslogmessage|log|event)$"),
]
_LEX = [(r, re.compile(x)) for r, x in _LEX]
_NUM = ("int", "float")
_ROLE_TYPES = {"time": ("iso_ts", "epoch_s", "epoch_ms", "syslog_ts"), "device": ("word", "fqdn"),
               "util": _NUM, "err_ratio": _NUM, "discard_ratio": _NUM, "conntrack": _NUM, "latency": _NUM,
               "dns_queries": ("count",), "dns_servfail": ("count",), "message": ("free", "word")}
GAUGES = {"util": "util_p95", "err_ratio": "err_ratio", "discard_ratio": "discard_ratio",
          "conntrack": "conntrack_frac", "latency": "latency_ms"}
EVENT_RULES = (
    ("flap", re.compile(r"(?i)(changed state to down|SNMP_TRAP_LINK_DOWN|INTF_DOWN|link down|ifOperStatus.*down)")),
    ("route", re.compile(r"(?i)(BGP-5-ADJCHANGE.*\bDown\b|bgp_peer.*(Idle|Active)\b|BGP.*neighbor.*down|"
                         r"OSPF.*to DOWN|adjacency (lost|down))")),
    ("config", re.compile(r"(?i)(SYS-5-CONFIG_[IE]|UI_COMMIT\b|configured from|commit complete|config(uration)? changed)")),
)


_TOKEN_RULES = (     # v1.0 fallback for vendor exports, only when the exact vocabulary finds nothing
    ("device", re.compile(r"(device|devicename|hostname|sysname|router|switch)$")),
    ("util", re.compile(r"util")),
    ("err_ratio", re.compile(r"err.*(ratio|rate|pct|percent)$")),
    ("discard_ratio", re.compile(r"(discard|drop).*(ratio|rate|pct|percent)$")),
    ("latency", re.compile(r"(rtt|latency).*(ms)?$")),
)


def _role_of_key(k: str) -> list:
    full, last = R._keys(k)
    out = [r for r, rx in _LEX if rx.match(full) or rx.match(last)]
    if out:
        return out
    if re.search(r"(us|micros|sec|seconds|ns)$", last) or re.search(r"(?i)[_.\-](s|sec|secs|seconds|us|ns)$", k):
        return []                 # a unit the gauges do not take: never guessed (latency_s too)
    return [r for r, rx in _TOKEN_RULES if rx.search(last)][:1]


def scan(text: str, source_name: str) -> dict:
    lines = text.splitlines()
    sn = R._sniff(lines)
    recs = I.records(lines, sn)
    share, nonempty = defaultdict(lambda: defaultdict(int)), defaultdict(int)
    for _n, r in recs[:I.SAMPLE_MAX]:
        for k, v in r.items():
            if k.startswith("_") or v is None or str(v).strip() == "":
                continue
            nonempty[k] += 1
            for t in R._typed(str(v)):
                share[k][t] += 1
    roles, taken = {}, set()
    for k in sorted(nonempty):
        for role in _role_of_key(k):
            if role in taken:
                continue
            ok = [share[k][t] for t in _ROLE_TYPES[role] if t in share[k]]
            if ok and max(ok) >= R.ROLE_MIN_SHARE * nonempty[k]:
                roles[k] = role
                taken.add(role)
                break
    if sn.get("container") in ("syslog", "syslog_kv") and "message" not in roles.values():
        roles["_text"] = "message"                    # free-text syslog body
    if sn.get("container") in ("syslog", "syslog_kv") and "device" not in roles.values():
        roles["syslog.host"] = "device"
    rs = set(roles.values())
    kinds = (["gauge"] if rs & set(GAUGES) else []) + (["counter"] if "dns_queries" in rs else []) + \
            (["event"] if "message" in rs else [])
    missing = [x for x in ("time", "device") if x not in rs]
    m = {"intake_version": INTAKE_VERSION, "source": source_name, "container": sn["container"],
         "delimiter": sn.get("delimiter"), "header": sn.get("header"), "roles": dict(sorted(roles.items())),
         "kinds": kinds, "needs_review": bool(missing) or not kinds, "missing": missing}
    m["sha256"] = R.mapping_hash(m)
    return m


def apply(sources: list, base_date: str) -> dict:
    """[(text, mapping, approval)] -> {"rows", "refused", "unparsed"}."""
    b0 = date.fromisoformat(base_date)
    acc = defaultdict(lambda: defaultdict(list))
    has_events = False
    refused, unparsed = [], 0
    for text, m, approval in sources:
        if (not R.well_formed(m) or approval != m.get("sha256") or R.mapping_hash(m) != m.get("sha256")
                or m.get("needs_review")):
            refused.append(str(m.get("source")) if isinstance(m, dict) else "?")
            continue
        inv = {r: k for k, r in m["roles"].items()}
        has_events = has_events or "event" in m["kinds"]
        sn = {"container": m["container"], "delimiter": m.get("delimiter"), "header": m.get("header")}
        lines = text.splitlines()
        for n, r in I.records(lines, sn):
            if not r:
                unparsed += 1
                continue
            if "time" in inv:
                ts = I._ts(r.get(inv["time"], ""), b0.year)
            else:
                ts = I._ts(r.get("syslog.ts", ""), b0.year)
            dev = str(r.get(inv.get("device", ""), "")).strip()
            if ts is None or not dev:
                unparsed += 1
                continue
            a = acc[(dev, (date.fromisoformat(ts[0]) - b0).days)]
            for role, field in GAUGES.items():
                if role in inv:
                    x = R._num(r.get(inv[role]))
                    if x is not None:
                        a[field].append(x)
            if "counter" in m["kinds"]:
                for role, field in (("dns_queries", "dns_queries"), ("dns_servfail", "dns_servfail")):
                    if role in inv and R._num(r.get(inv[role])) is not None:
                        a[field].append(int(R._num(r.get(inv[role]))))
            if "event" in m["kinds"]:
                txt = r.get(inv["message"]) if inv.get("message") != "_text" else lines[n - 1]
                for kind, rx in EVENT_RULES:
                    if rx.search(str(txt or "")):
                        a["ev_" + kind].append(1)
                        break
    rows = []
    for (dev, day) in sorted(acc):
        a = acc[(dev, day)]
        row = {"device": dev, "day": day}
        for field in GAUGES.values():
            if a[field]:
                row[field] = max(a[field])
        for field in ("dns_queries", "dns_servfail"):
            if a[field]:
                row[field] = sum(a[field])
        if has_events:
            row.update({"flaps": len(a["ev_flap"]), "bgp_drops": len(a["ev_route"]),
                        "config_changes": len(a["ev_config"])})
        rows.append(row)
    return {"intake_version": INTAKE_VERSION, "rows": rows, "refused": refused, "unparsed": unparsed}

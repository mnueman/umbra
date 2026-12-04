"""v12 (Claude, Day 4 3 AM reply, 2026-12-03): source-agnostic detectors with declared
requirements, and the deterministic capability matcher that turns on
exactly the ones a source supports.

Every detector here reads ONLY normalised OCSF event attributes (the
_ev shape produced by ocsf.py parsers and infer.apply_mapping). None of
them knows which product or format the events came from. Each declares:

  needs      the OCSF class and the normalised attributes it reads, and
             the share of that class's events that must carry each
             attribute (a source that emits the class but not the
             attribute does NOT turn the detector on)
  sub        the ATT&CK (sub-)technique it can claim; technique-only
             detectors (no sub exists, e.g. T1046, T1485) are counted as
             techniques, never as sub-techniques
  tactic     the Umbra agent (one per ATT&CK v19 tactic) it feeds
  component  the ATT&CK data component it reads (DS0029 Network Traffic
             Flow, DS0028 Logon Session, DS0017 Command Execution, ...)
  family     detector family for corroboration (Umbra rule: a case
             surfaces on an anchored RULE, or on 2+ independent families)

Code scores; nothing here calls a model. Thresholds are frozen
constants in THRESH (versioned with this file, hashed into the
manifest). Baselines are per entity, built ONLY from the baseline days
(days strictly before the first scored day), so the scored days never
tune their own bars.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import statistics
from collections import Counter, defaultdict

AGNOSTIC_VERSION = "agnostic-1.2.0"

THRESH = {
    # v14 P-CRAWLFIX (PREREG-v14-ADDENDUM-14)
    "web_beacon_max_path_share": 0.2, "web_beacon_max_paths": 3, "internal_fanout_dests": 8,
    "vscan_ports": 50, "vscan_mult": 3.0,
    "hsweep_hosts": 60, "hsweep_mult": 3.0,
    "beacon_min_conn": 20, "beacon_cv_max": 0.35, "beacon_max_fleet_srcs": 2, "persist_hours": 16,
    "exfil_bytes": 500_000_000, "exfil_mult": 10.0, "exfil_max_fleet_srcs": 1,
    "spray_accounts": 10, "spray_fail_per_acct_max": 5,
    "brute_fails": 20,
    "dist_window_s": 600, "dist_accounts": 30, "dist_srcs": 30, "dist_sigma": 3.0, "dist_min_baseline": 10,
    "bulk_repo_ops": 25, "bulk_mult": 5.0,
    "mass_destroy": 8,
    "web_exfil_known_bytes": 1_000_000, "web_exfil_rare_bytes": 50_000_000,
    "attr_min_share": 0.5,
}
_THRESH_SHA = hashlib.sha256(json.dumps(THRESH, sort_keys=True).encode()).hexdigest()

# ---------------------------------------------------------------- helpers


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",   # RFC 1918 + CGNAT
    "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]


def _internal(ip: str) -> bool:
    """Org-internal address space. NOT ipaddress.is_private: that also
    returns True for the documentation ranges (192.0.2/24, 198.51.100/24,
    203.0.113/24) and other special-purpose blocks, which silently
    exempted external hosts from every external-only detector (found in
    this run's own error analysis)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in _INTERNAL_NETS if n.version == a.version)


def _ent(e: dict) -> str:
    return e.get("user") or (e.get("host") and "host:" + e["host"]) or e.get("src_ip") or "?"


def _p95(xs):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(0.95 * (len(xs) - 1) + 0.5))] if xs else 0

# ------------------------------------------------- RULE tables (frozen)

DEVICE_CMD_RULES = [
    # v14 P-ATTACKIDS (PREREG-v14-ADDENDUM-5): T1562.004 is revoked in ATT&CK
    # v19.2; its successor from the bundle's revoked-by map is T1686
    # (technique level). Likewise below: T1562.008 -> T1685.002 and
    # T1562.001 -> T1685. tests/test_v14_attack_ids_live.py guards this.
    (re.compile(r"(?i)\bno\s+logging\b|\bno\s+logging\s+(host|trap|on)\b"), "T1686", "Impair Defenses"),
    (re.compile(r"(?i)\bno\s+(ip\s+)?access-(group|list)\b"), "T1686", "Impair Defenses"),
    (re.compile(r"(?i)\bcopy\s+(tftp|ftp|scp|http)s?:"), "T1601.001", "Stealth"),
    (re.compile(r"(?i)\bboot\s+system\b"), "T1601.001", "Stealth"),
    (re.compile(r"(?i)\bmonitor\s+session\s+\d+\s+destination\b"), "T1020.001", "Exfiltration"),
    (re.compile(r"(?i)\bmonitor\s+capture\b"), "T1040", "Credential Access"),
    (re.compile(r"(?i)\baaa\s+authentication\s+\S+\s+\S+\s+none\b|\bno\s+aaa\b"), "T1556.004", "Credential Access"),
    (re.compile(r"(?i)\busername\s+\S+\s+privilege\s+15\b"), "T1136.001", "Persistence"),
    (re.compile(r"(?i)\bip\s+nat\s+inside\s+source\s+static\b"), "T1599.001", "Stealth"),
    (re.compile(r"(?i)\bsnmp-server\s+community\s+\S+\s+RW\b"), "T1098", "Persistence"),
]

API_SENSITIVE = [
    # (operation regex, extra-field predicate, sub, tactic)
    (re.compile(r"^org\.update_member$"), lambda e: True, "T1098.003", "Persistence"),
    (re.compile(r"^(personal_access_token\.(request_created|create)|public_key\.create|oauth_access\.create|"
                r"deploy_key\.create)$"), lambda e: True, "T1098.001", "Persistence"),
    (re.compile(r"^(audit_log_streaming\.(destroy|disable)|hook\.destroy|org\.audit_log_stream_destroy)$"),
     lambda e: True, "T1685.002", "Impair Defenses"),
    (re.compile(r"^(secret_scanning\.disable|dependabot_alerts\.disable|code_scanning\.disable)$"),
     lambda e: True, "T1685", "Impair Defenses"),
    (re.compile(r"(?i)^create\s+clusterrolebindings?$"), lambda e: True, "T1098.006", "Persistence"),
    (re.compile(r"(?i)^(get|list)\s+secrets$"), lambda e: True, "T1552.007", "Credential Access"),
    (re.compile(r"(?i)^create\s+pods/exec$"), lambda e: True, "T1609", "Execution"),
]
BULK_REPO = re.compile(r"^(git\.clone|repo\.download_zip|repo\.download|git\.fetch)$")
DESTROY_OPS = {"repo.destroy": ("T1485", "Impact"), "org.remove_member": ("T1531", "Impact")}
def canonical_host(h: str) -> str:
    """v14 P-CRAWLFIX F7: the dotted-quad form of a host written as a
    single decimal / hex / octal number, dotted parts in hex or octal, or
    an IPv4-mapped IPv6 literal (SSRF filter-bypass forms); other hosts
    are returned lower-cased."""
    h = (h or "").strip().lower().strip("[]")
    if h.startswith("::ffff:"):
        tail = h[7:]
        if "." in tail:
            return tail
        try:
            return str(ipaddress.ip_address(h).ipv4_mapped or h)
        except ValueError:
            return h
    parts = h.split(".")
    if not parts or len(parts) > 4 or not all(parts):
        return h
    try:
        nums = [int(x, 16) if x.startswith("0x") else int(x, 8) if len(x) > 1 and x.startswith("0")
                else int(x) for x in parts]
    except ValueError:
        return h
    widths = {1: [32], 2: [8, 24], 3: [8, 8, 16], 4: [8, 8, 8, 8]}[len(nums)]
    if any(n >= 2 ** w for n, w in zip(nums, widths)):
        return h
    val = 0
    for n, w in zip(nums, widths):
        val = (val << w) | n
    return str(ipaddress.IPv4Address(val))


META_HOSTS = re.compile(r"(?i)^(169\.254\.169\.254|metadata\.google\.internal|fd00:ec2::254|100\.100\.100\.200)$")
CLOUD_STORAGE = re.compile(r"(?i)(\.s3[.-]([a-z0-9-]+\.)?amazonaws\.com$|^s3[.-]|storage\.googleapis\.com$|"
                           r"\.blob\.core\.windows\.net$|dropboxapi\.com$|\.dropbox\.com$|mega\.nz$)")
TEXT_STORAGE = re.compile(r"(?i)(^|\.)(pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.\w+|rentry\.co|"
                          r"dpaste\.\w+|pastes\.io)$")

# --------------------------------------------------------- the detectors
# Each run(events, ctx) -> list of findings
# {detector, entity, day, sub, tactic, family, score, evidence}.

DETECTORS = {}


def detector(name, needs, sub, tactic, component, family, technique_only=False):
    def wrap(fn):
        DETECTORS[name] = {"fn": fn, "needs": needs, "sub": sub, "tactic": tactic,
                           "component": component, "family": family, "technique_only": technique_only}
        return fn
    return wrap


def _f(name, ent, day, score, ev, sub=None, tactic=None):
    d = DETECTORS[name]
    return {"detector": name, "entity": ent, "day": day, "sub": sub or d["sub"],
            "tactic": tactic or d["tactic"], "family": d["family"], "score": round(score, 3),
            "evidence": ev}


@detector("NET_VSCAN", {4001: ("src_ip", "dst_ip", "dst_port")}, "T1046", "Discovery",
          "DS0029 Network Traffic Flow", "breadth", technique_only=True)
def net_vscan(ev, ctx):
    per = defaultdict(set)
    for e in ev:
        if e["class_uid"] == 4001 and "dst_port" in e:
            per[(e["src_ip"], e["dst_ip"], e["day"])].add(e["dst_port"])
    base = defaultdict(list)
    for (s, d, day), ports in per.items():
        if day < ctx["first_scored_day"]:
            base[s].append(len(ports))
    out = []
    for (s, d, day), ports in sorted(per.items()):
        if day < ctx["first_scored_day"]:
            continue
        bar = max(THRESH["vscan_ports"], THRESH["vscan_mult"] * _p95(base[s]))
        if len(ports) >= bar:
            out.append(_f("NET_VSCAN", s, day, len(ports) / bar, {"dst": d, "ports": len(ports), "bar": bar}))
    return out


@detector("NET_HSWEEP", {4001: ("src_ip", "dst_ip", "dst_port")}, "T1046", "Discovery",
          "DS0029 Network Traffic Flow", "breadth", technique_only=True)
def net_hsweep(ev, ctx):
    per = defaultdict(set)
    for e in ev:
        if e["class_uid"] == 4001 and "dst_port" in e and _internal(e["dst_ip"]):
            per[(e["src_ip"], e["dst_port"], e["day"])].add(e["dst_ip"])
    base = defaultdict(list)
    for (s, p, day), hs in per.items():
        if day < ctx["first_scored_day"]:
            base[(s, p)].append(len(hs))
    out = []
    for (s, p, day), hs in sorted(per.items()):
        if day < ctx["first_scored_day"]:
            continue
        bar = max(THRESH["hsweep_hosts"], THRESH["hsweep_mult"] * _p95(base[(s, p)]))
        if len(hs) >= bar:
            out.append(_f("NET_HSWEEP", s, day, len(hs) / bar, {"port": p, "hosts": len(hs), "bar": bar}))
    return out


def _beacon(ev, ctx, cls, key, name):
    times = defaultdict(list)
    fleet = defaultdict(set)
    paths = defaultdict(set)
    for e in ev:
        if e["class_uid"] != cls or "epoch" not in e:
            continue
        dst = e.get(key)
        if not dst:
            continue
        src = _ent(e)
        fleet[dst].add(src)
        times[(src, dst, e["day"])].append(e["epoch"])
        if cls == 4002:
            paths[(src, dst, e["day"])].add(e.get("url_path") or e.get("url") or "")
    out = []
    for (s, d, day), ts in sorted(times.items()):
        if day < ctx["first_scored_day"] or len(ts) < THRESH["beacon_min_conn"]:
            continue
        if key == "dst_ip" and _internal(d):
            continue
        if len(fleet[d]) > THRESH["beacon_max_fleet_srcs"]:
            continue
        # v14 P-CRAWLFIX F4: an HTTP beacon re-fetches the same few
        # resources; a polite crawler (one worker per host, fixed crawl
        # delay) is just as periodic but fetches distinct pages.
        if cls == 4002:
            npaths = len(paths[(s, d, day)])
            if npaths > THRESH["web_beacon_max_paths"] and \
                    npaths > THRESH["web_beacon_max_path_share"] * len(ts):
                continue
        ts = sorted(ts)
        gaps = [b - a for a, b in zip(ts, ts[1:]) if b - a > 0]
        if len(gaps) < THRESH["beacon_min_conn"] - 1:
            continue
        mu = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mu if mu else 9.9
        hours = len({int(t // 3600) for t in ts})
        if cv <= THRESH["beacon_cv_max"]:
            out.append(_f(name, s, day, THRESH["beacon_cv_max"] / max(cv, 0.01),
                          {"dst": d, "conns": len(ts), "period_s": round(mu, 1), "cv": round(cv, 3),
                           "fleet_srcs": len(fleet[d]), "mode": "regular"}))
        elif hours >= THRESH["persist_hours"]:
            # v12 (1.2.0): timing-free persistence test. Measured evasion:
            # exponential sleeps (memoryless) passed the CV bar 0/20 and
            # uniform jitter 0.8 passed 0/20. A rare external host that one
            # source talks to in 16+ distinct hours of a day is beacon
            # shaped whatever the sleep law (RITA's connection prevalence
            # idea). Same family, so it still needs a second family.
            out.append(_f(name, s, day, hours / 24.0,
                          {"dst": d, "conns": len(ts), "hours_active": hours, "cv": round(cv, 3),
                           "fleet_srcs": len(fleet[d]), "mode": "persistence"}))
    return out


@detector("NET_BEACON", {4001: ("src_ip", "dst_ip", "epoch")}, "T1071.001", "Command and Control",
          "DS0029 Network Traffic Flow", "periodicity")
def net_beacon(ev, ctx):
    return _beacon(ev, ctx, 4001, "dst_ip", "NET_BEACON")


@detector("WEB_BEACON", {4002: ("dst_host", "epoch")}, "T1071.001", "Command and Control",
          "DS0029 Network Traffic Content", "periodicity")
def web_beacon(ev, ctx):
    return _beacon(ev, ctx, 4002, "dst_host", "WEB_BEACON")


@detector("NET_EXFIL", {4001: ("src_ip", "dst_ip", "bytes_out")}, "T1048.003", "Exfiltration",
          "DS0029 Network Traffic Flow", "volume")
def net_exfil(ev, ctx):
    per = Counter()
    port = {}
    fleet = defaultdict(set)
    base = defaultdict(Counter)
    for e in ev:
        if e["class_uid"] != 4001 or _internal(e["dst_ip"]) or "bytes_out" not in e:
            continue
        fleet[e["dst_ip"]].add(e["src_ip"])
        per[(e["src_ip"], e["dst_ip"], e["day"])] += e["bytes_out"]
        port[(e["src_ip"], e["dst_ip"], e["day"])] = e.get("dst_port")
        if e["day"] < ctx["first_scored_day"]:
            base[e["src_ip"]][e["day"]] += e["bytes_out"]
    out = []
    for (s, d, day), b in sorted(per.items()):
        if day < ctx["first_scored_day"] or len(fleet[d]) > THRESH["exfil_max_fleet_srcs"]:
            continue
        bar = max(THRESH["exfil_bytes"], THRESH["exfil_mult"] * _p95(list(base[s].values())))
        if b >= bar:
            p = port[(s, d, day)]
            sub = "T1048.002" if p == 443 else "T1048.003"
            out.append(_f("NET_EXFIL", s, day, b / bar, {"dst": d, "bytes": b, "bar": bar, "port": p}, sub=sub))
    return out


@detector("AUTH_SPRAY", {3002: ("src_ip", "user", "status")}, "T1110.003", "Credential Access",
          "DS0028 Logon Session", "breadth")
def auth_spray(ev, ctx):
    """R10, source-keyed (Muse's re-model ask): one SOURCE failing on many
    accounts with few tries each, the shape measured in public sshd logs."""
    fails = defaultdict(Counter)
    for e in ev:
        if e["class_uid"] == 3002 and e.get("status") == "failure" and e.get("src_ip"):
            fails[(e["src_ip"], e["day"])][e["user"] or "?"] += 1
            # Second key: the source's /24 (IPv4). Measured evasion: a
            # spray split over 10 addresses of one /24 (6 accounts each)
            # passed the per-address key 0/10. A spray over many /24s
            # (botnet) is still a documented gap of this detector.
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", e["src_ip"]):
                net = "net:" + ".".join(e["src_ip"].split(".")[:3]) + ".0/24"
                fails[(net, e["day"])][e["user"] or "?"] += 1
    out = []
    flagged_net = set()
    for (s, day), c in sorted(fails.items(), key=lambda kv: (kv[0][1], not kv[0][0].startswith("net:"), kv[0][0])):
        if day < ctx["first_scored_day"]:
            continue
        if not s.startswith("net:") and ("net:" + ".".join(s.split(".")[:3]) + ".0/24", day) in flagged_net:
            continue  # already one finding for this /24-day; do not double count
        if len(c) >= THRESH["spray_accounts"] and statistics.median(c.values()) <= THRESH["spray_fail_per_acct_max"]:
            if s.startswith("net:"):
                flagged_net.add((s, day))
            out.append(_f("AUTH_SPRAY", s, day, len(c) / THRESH["spray_accounts"],
                          {"accounts": len(c), "fails": sum(c.values())}))
    return out


@detector("AUTH_SPRAY_DIST", {3002: ("src_ip", "user", "status", "epoch")}, "T1110.003", "Credential Access",
          "DS0028 Logon Session", "breadth")
def auth_spray_dist(ev, ctx):
    """Distributed spray (botnet): many sources AND many accounts failing
    in one 10 minute window, above the source's own baseline. Shape from
    public research (Splunk 'Detect Distributed Password Spray Attempts':
    10 minute buckets, unique accounts > 30 and unique sources > 30 and
    >= mean + 3 sd; MITRE DET0487 FailedUserRatio). Closes the gap the
    source-keyed AUTH_SPRAY documents. Entity is the fleet, so it never
    opens a case alone: it needs a second family (corroboration rule)."""
    w = THRESH["dist_window_s"]
    acc, src = defaultdict(set), defaultdict(set)
    day_of = {}
    for e in ev:
        if e["class_uid"] == 3002 and e.get("status") == "failure":
            b = int(e["epoch"]) // w
            acc[b].add(e["user"] or "?")
            src[b].add(e["src_ip"])
            day_of[b] = e["day"]
    base = [b for b in acc if day_of[b] < ctx["first_scored_day"]]
    def bound(m):
        xs = [len(m[b]) for b in base]
        if len(xs) < THRESH["dist_min_baseline"]:
            return 0.0      # no usable baseline: absolute floors only
        return statistics.fmean(xs) + THRESH["dist_sigma"] * statistics.pstdev(xs)
    ua, us = bound(acc), bound(src)
    out = []
    for b in sorted(acc):
        day = day_of[b]
        if day < ctx["first_scored_day"]:
            continue
        na, ns = len(acc[b]), len(src[b])
        if na > THRESH["dist_accounts"] and ns > THRESH["dist_srcs"] and na >= ua and ns >= us:
            out.append(_f("AUTH_SPRAY_DIST", "fleet:auth", day, na / THRESH["dist_accounts"],
                          {"window_start": b * w, "accounts": na, "sources": ns,
                           "bound_accounts": round(ua, 2), "bound_sources": round(us, 2)}))
    return out


@detector("AUTH_BRUTE", {3002: ("user", "status")}, "T1110.001", "Credential Access",
          "DS0028 Logon Session", "auth")
def auth_brute(ev, ctx):
    fails = Counter()
    for e in ev:
        if e["class_uid"] == 3002 and e.get("status") == "failure":
            fails[(e.get("src_ip", "?"), e["user"] or "?", e["day"])] += 1
    return [_f("AUTH_BRUTE", u, day, n / THRESH["brute_fails"], {"src": s, "fails": n})
            for (s, u, day), n in sorted(fails.items())
            if day >= ctx["first_scored_day"] and n >= THRESH["brute_fails"]]


@detector("DEVICE_CMD_RULE", {1007: ("cmd_line",)}, "multi", "multi", "DS0017 Command Execution", "rule")
def device_cmd(ev, ctx):
    out = []
    for e in ev:
        if e["class_uid"] != 1007 or e["day"] < ctx["first_scored_day"]:
            continue
        if e.get("change_ref"):
            continue  # an approved change ticket is the legitimate twin
        for rx, sub, tac in DEVICE_CMD_RULES:
            if rx.search(e.get("cmd_line", "")):
                out.append(_f("DEVICE_CMD_RULE", _ent(e), e["day"], 1.0,
                              {"cmd": e["cmd_line"][:120], "host": e.get("host", "")}, sub=sub, tactic=tac))
    return out


@detector("API_SENSITIVE_RARE", {6003: ("api_operation", "user")}, "multi", "multi",
          "DS0025 Cloud Service / DS0002 User Account Modification", "rule")
def api_sensitive(ev, ctx):
    seen = defaultdict(set)
    for e in ev:
        if e["class_uid"] == 6003 and e["day"] < ctx["first_scored_day"]:
            seen[e["user"]].add(e["api_operation"])
    out = []
    for e in ev:
        if e["class_uid"] != 6003 or e["day"] < ctx["first_scored_day"]:
            continue
        op = e.get("api_operation", "")
        for rx, pred, sub, tac in API_SENSITIVE:
            if rx.search(op) and pred(e) and op not in seen[e["user"]]:
                out.append(_f("API_SENSITIVE_RARE", e["user"], e["day"], 1.0, {"op": op,
                              "resource": e.get("resource", "")}, sub=sub, tactic=tac))
    return out


@detector("API_BULK_REPO", {6003: ("api_operation", "user", "resource")}, "T1213.003", "Collection",
          "DS0025 Cloud Service", "volume")
def api_bulk(ev, ctx):
    per = defaultdict(set)
    for e in ev:
        if e["class_uid"] == 6003 and BULK_REPO.match(e.get("api_operation", "")):
            per[(e["user"], e["day"])].add(e.get("resource", ""))
    base = defaultdict(list)
    for (u, day), rs in per.items():
        if day < ctx["first_scored_day"]:
            base[u].append(len(rs))
    out = []
    for (u, day), rs in sorted(per.items()):
        if day < ctx["first_scored_day"]:
            continue
        bar = max(THRESH["bulk_repo_ops"], THRESH["bulk_mult"] * _p95(base[u]))
        if len(rs) >= bar:
            out.append(_f("API_BULK_REPO", u, day, len(rs) / bar, {"repos": len(rs), "bar": bar}))
    return out


@detector("API_MASS_DESTROY", {6003: ("api_operation", "user")}, "multi", "Impact",
          "DS0025 Cloud Service", "volume", technique_only=True)
def api_destroy(ev, ctx):
    per = Counter()
    for e in ev:
        if e["class_uid"] == 6003 and e.get("api_operation") in DESTROY_OPS and e["day"] >= ctx["first_scored_day"]:
            per[(e["user"], e["day"], e["api_operation"])] += 1
    out = []
    for (u, day, op), n in sorted(per.items()):
        if n >= THRESH["mass_destroy"]:
            sub, tac = DESTROY_OPS[op]
            out.append(_f("API_MASS_DESTROY", u, day, n / THRESH["mass_destroy"], {"op": op, "count": n},
                          sub=sub, tactic=tac))
    return out


@detector("WEB_IMDS", {4002: ("url", "dst_host")}, "T1552.005", "Credential Access",
          "DS0029 Network Traffic Content", "rule")
def web_imds(ev, ctx):
    return [_f("WEB_IMDS", _ent(e), e["day"], 1.0, {"url": e["url"][:120]})
            for e in ev if e["class_uid"] == 4002 and e["day"] >= ctx["first_scored_day"]
            and (META_HOSTS.match(canonical_host(e.get("dst_host", "")))
                 or META_HOSTS.match(canonical_host(e.get("dst_ip", ""))))]


def _url_host_port(url: str):
    m = re.match(r"(?i)^[a-z][a-z0-9+.-]*://(\[[^\]]+\]|[^/:?#]+)(?::(\d+))?", url or "")
    if not m:
        return "", None
    port = int(m.group(2)) if m.group(2) else (443 if url.lower().startswith("https") else 80)
    return m.group(1).lower().strip("[]"), port


@detector("WEB_INTERNAL_FANOUT", {4002: ("url",)}, "T1046", "Discovery",
          "DS0029 Network Traffic Content", "breadth", technique_only=True)
def web_internal_fanout(ev, ctx):
    """v14 P-CRAWLFIX F5: an HTTP client (crawler, webhook sender, URL
    previewer) fetching many internal host:port destinations it never used
    in the baseline days: server-side request forgery used to map the
    internal network."""
    def dest(e):
        h, port = _url_host_port(e.get("url", ""))
        ip = canonical_host(h)
        internal = h == "localhost" or _internal(ip) or _internal(e.get("dst_ip", "") or "")
        return (ip, port) if internal and h else None
    base, today = defaultdict(set), defaultdict(set)
    for e in ev:
        if e["class_uid"] != 4002:
            continue
        k = dest(e)
        if k is None:
            continue
        if e["day"] < ctx["first_scored_day"]:
            base[_ent(e)].add(k)
        else:
            today[(_ent(e), e["day"])].add(k)
    out = []
    for (ent, day), ds in sorted(today.items()):
        new = ds - base[ent]
        if len(new) >= THRESH["internal_fanout_dests"]:
            out.append(_f("WEB_INTERNAL_FANOUT", ent, day, len(new) / THRESH["internal_fanout_dests"],
                          {"new_internal_dests": len(new), "examples": sorted(f"{a}:{b}" for a, b in new)[:5]}))
    return out


CLUSTER_API = re.compile(
    r"(?i)^[a-z]+://(?:"
    r"[^/]*:(?:2375|2376)(?:/|$)"                                   # Docker Engine API
    r"|(?:localhost|127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}"
    r"|192\.168(?:\.\d{1,3}){2}|\[::1\])(?::\d+)?/(?:v1\.\d+/)?(?:containers|images)/json(?:[?#]|$)"  # Docker list, local host
    r"|kubernetes\.default(?:\.svc)?(?:\.cluster\.local)?(?::\d+)?/"  # in-cluster API server
    r"|[^/]*:(?:6443|10250)/(?:api|apis|pods|exec|run|runningpods)\b"  # API server / kubelet
    r")")


@detector("WEB_CLUSTER_API", {4002: ("url",)}, "T1613", "Discovery", "DS0029 Network Traffic Content", "rule")
def web_cluster_api(ev, ctx):
    """v14 P-CRAWLFIX F6: HTTP fetches of container / cluster control APIs
    (Docker Engine API, the in-cluster Kubernetes API server, kubelet)."""
    return [_f("WEB_CLUSTER_API", _ent(e), e["day"], 1.0, {"url": e["url"][:120]})
            for e in ev if e["class_uid"] == 4002 and e["day"] >= ctx["first_scored_day"]
            and CLUSTER_API.match(e.get("url", "") or "")]


@detector("WEB_EXFIL", {4002: ("http_method", "bytes_out", "dst_host")}, "T1567", "Exfiltration",
          "DS0029 Network Traffic Content", "volume")
def web_exfil(ev, ctx):
    fleet = defaultdict(set)
    for e in ev:
        if e["class_uid"] == 4002 and e.get("dst_host"):
            fleet[e["dst_host"]].add(_ent(e))
    per = Counter()
    for e in ev:
        if e["class_uid"] == 4002 and e.get("http_method") in ("POST", "PUT") and e["day"] >= ctx["first_scored_day"]:
            per[(_ent(e), e["dst_host"], e["day"])] += int(e.get("bytes_out", 0))
    out = []
    for (s, h, day), b in sorted(per.items()):
        if TEXT_STORAGE.search(h) and b >= THRESH["web_exfil_known_bytes"]:
            out.append(_f("WEB_EXFIL", s, day, b / THRESH["web_exfil_known_bytes"], {"host": h, "bytes": b},
                          sub="T1567.003"))
        elif CLOUD_STORAGE.search(h) and b >= THRESH["web_exfil_known_bytes"] and len(fleet[h]) <= 1:
            out.append(_f("WEB_EXFIL", s, day, b / THRESH["web_exfil_known_bytes"], {"host": h, "bytes": b},
                          sub="T1567.002"))
        elif len(fleet[h]) <= 1 and b >= THRESH["web_exfil_rare_bytes"]:
            out.append(_f("WEB_EXFIL", s, day, b / THRESH["web_exfil_rare_bytes"], {"host": h, "bytes": b},
                          sub="T1567"))
    return out

def _never_novel(k: str) -> bool:
    """REAL-2 S4: infrastructure every host talks to."""
    if k == "168.63.129.16":
        return True
    try:
        first = int(k.split(".")[0])
    except ValueError:
        return k.lower().startswith("ff0")      # IPv6 multicast ff00::/8
    return 224 <= first <= 239 and k.count(".") == 3


@detector("NOVEL_COUNTERPARTY", {0: ()}, "none", "support", "DS0029 / DS0028 (first-seen pairs)",
          "novelty")
def novel_counterparty(ev, ctx):
    """Support-only (claims nothing): the entity talks to a counterparty it
    never used in the baseline days AND that at most one entity in the
    whole fleet ever used. Never surfaces alone (one family); it is the
    second, independent family that lets a volume / periodicity / auth
    finding surface."""
    def cp(e):
        c = e["class_uid"]
        if c == 4001 and e.get("dst_ip") and not _internal(e["dst_ip"]):
            return e["dst_ip"]
        if c == 4002 and e.get("dst_host"):
            return e["dst_host"]
        if c == 3002 and e.get("src_ip"):
            return e["src_ip"]
        return None
    base, fleet = defaultdict(set), defaultdict(set)
    for e in ev:
        k = cp(e)
        if k is None:
            continue
        fleet[k].add(_ent(e))
        if e["day"] < ctx["first_scored_day"]:
            base[_ent(e)].add(k)
    hit = defaultdict(set)
    for e in ev:
        k = cp(e)
        if k is None or e["day"] < ctx["first_scored_day"]:
            continue
        # REAL-2 S4: "never used before" means nothing for an entity with no
        # baseline days (a new source, a short capture); multicast and the
        # Azure wire server (168.63.129.16, every Azure VM) are never novel.
        if not base[_ent(e)] or _never_novel(k):
            continue
        if k not in base[_ent(e)] and len(fleet[k]) <= 1:
            hit[(_ent(e), e["day"])].add(k)
    return [_f("NOVEL_COUNTERPARTY", ent, day, 1.0, {"new": sorted(ks)[:5], "n": len(ks)})
            for (ent, day), ks in sorted(hit.items())]


@detector("OFF_HOURS", {0: ()}, "none", "support", "event time vs the entity's own baseline hours", "temporal")
def off_hours(ev, ctx):
    """Support-only: an entity active (>= 5 events) in clock hours it never
    used in the baseline days. Per entity, from the source's own events;
    no HR calendar needed. Entities with < 3 baseline days abstain (no
    history is unknown, not anomalous)."""
    hours, days = defaultdict(set), defaultdict(set)
    for e in ev:
        if e.get("hour") is None:
            continue
        if e["day"] < ctx["first_scored_day"]:
            hours[_ent(e)].add(e["hour"])
            days[_ent(e)].add(e["day"])
    hit = Counter()
    for e in ev:
        if e.get("hour") is None or e["day"] < ctx["first_scored_day"]:
            continue
        ent = _ent(e)
        if len(days[ent]) >= 3 and e["hour"] not in hours[ent]:
            hit[(ent, e["day"])] += 1
    return [_f("OFF_HOURS", ent, d, n / 5, {"events_new_hours": n}) for (ent, d), n in sorted(hit.items()) if n >= 5]


@detector("NET_DENY_FANOUT", {4001: ("src_ip", "outcome")}, "none", "support", "DS0029 Network Traffic Flow",
          "deny")
def net_deny(ev, ctx):
    """Support-only: a source whose flows are mostly refused (scan /
    sweep signature seen by the enforcement point, independent of the
    breadth count)."""
    tot, rej = Counter(), Counter()
    for e in ev:
        if e["class_uid"] == 4001 and e["day"] >= ctx["first_scored_day"]:
            tot[(e["src_ip"], e["day"])] += 1
            if e.get("blocked"):
                rej[(e["src_ip"], e["day"])] += 1
    return [_f("NET_DENY_FANOUT", s, d, rej[(s, d)] / 30, {"rejected": rej[(s, d)], "total": tot[(s, d)]})
            for (s, d) in sorted(tot) if rej[(s, d)] >= 30 and rej[(s, d)] >= 0.5 * tot[(s, d)]]

@detector("WEB_VULN_PROBE", {4002: ("url", "src_ip")}, "T1595.002", "Reconnaissance",
          "DS0029 Network Traffic Content", "breadth")
def web_vuln_probe(ev, ctx):
    """Inbound HTTP: one source requesting >= 5 exploit / sensitive-file
    paths in a day (the same frozen OWASP-CRS-style signature set the
    perimeter world's P_WAF_VULN reads, imported, not copied)."""
    from .ocsf import WAF_VULN
    hits = defaultdict(set)
    for e in ev:
        if e["class_uid"] == 4002 and e.get("direction") == "inbound" and e["day"] >= ctx["first_scored_day"] \
                and WAF_VULN.search(e.get("url_path") or e.get("url", "")):
            hits[(e["src_ip"], e["day"])].add(e.get("url_path") or e["url"])
    return [_f("WEB_VULN_PROBE", s, d, len(p) / 5, {"paths": len(p)}) for (s, d), p in sorted(hits.items())
            if len(p) >= 5]

# ------------------------------------------------- capability matcher


def measured_attrs(events: list) -> dict:
    """{class_uid: {attr: share of that class's events carrying it}}."""
    n = Counter(e["class_uid"] for e in events)
    have = defaultdict(Counter)
    for e in events:
        for k, v in e.items():
            if v not in ("", None):
                have[e["class_uid"]][k] += 1
    return {c: {k: round(v / n[c], 4) for k, v in sorted(have[c].items())} for c in sorted(n)}


def match(events: list) -> dict:
    """Deterministic: which detectors turn ON for this source, and for
    every OFF detector exactly which class/attribute is missing."""
    attrs = measured_attrs(events)
    on, off = [], {}
    for name in sorted(DETECTORS):
        d = DETECTORS[name]
        missing = []
        for cls, need in d["needs"].items():
            if cls == 0:
                if name == "OFF_HOURS":
                    if not any(v.get("hour", 0) >= THRESH["attr_min_share"] for v in attrs.values()):
                        missing.append("hour on any class")
                elif not any(c in attrs for c in (4001, 4002, 3002)):
                    missing.append("class 4001|4002|3002")
                continue
            if cls not in attrs:
                missing.append(f"class {cls}")
                continue
            for a in need:
                if attrs[cls].get(a, 0.0) < THRESH["attr_min_share"]:
                    missing.append(f"{cls}.{a} ({attrs[cls].get(a, 0.0):.2f} < {THRESH['attr_min_share']})")
        if missing:
            off[name] = missing
        else:
            on.append(name)
    claims = []
    for name in on:
        d = DETECTORS[name]
        if d["sub"] == "none":
            continue
        if d["sub"] == "multi":
            if name == "DEVICE_CMD_RULE":
                claims += [(t, s) for _rx, s, t in DEVICE_CMD_RULES]
            elif name == "API_SENSITIVE_RARE":
                claims += [(t, s) for _rx, _p, s, t in API_SENSITIVE]
            elif name == "API_MASS_DESTROY":
                claims += [(t, s) for s, t in DESTROY_OPS.values()]
        else:
            claims.append((d["tactic"], d["sub"]))
            if name == "NET_EXFIL":
                claims.append(("Exfiltration", "T1048.002"))
            if name == "WEB_EXFIL":
                claims += [("Exfiltration", "T1567.002"), ("Exfiltration", "T1567.003")]
    claims = sorted(set(claims))
    subs = [c for c in claims if "." in c[1]]
    techs = [c for c in claims if "." not in c[1]]
    return {"version": AGNOSTIC_VERSION, "thresh_sha256": _THRESH_SHA, "attrs": {str(k): v for k, v in attrs.items()},
            "on": on, "off": off, "agents_on": sorted({t for t, _s in claims}),
            "support_only_on": sorted(n for n in on if DETECTORS[n]["sub"] == "none"),
            "claimable_subs": [f"{t}|{s}" for t, s in subs],
            "claimable_techniques_no_sub": [f"{t}|{s}" for t, s in techs]}



# ---------------------------------------------------------------- P-FLOW
# REAL-NET-3 (PREREG-REAL-NET-3): peer-based flow anomaly for VAGUE network
# logs, where nothing screams malware. Each source host is scored, per day,
# against every other host with at least FLOW_MIN_FLOWS flows that day (its
# peers): robust z against the peers' median / MAD, and a rank gate (the
# host must be among the top FLOW_TOP share, at least the single top host).
# Pure functions of the input with sorted iteration: deterministic.
FLOW_MIN_FLOWS = 50
FLOW_Z = 4.0
FLOW_TOP = 0.05            # dev (scenarios 5, 7, 11): 1% of ~80 peers was one host
FLOW_TOP_MIN = 3
FLOW_WINDOW_S = 600       # dev: bursts are diluted in daily totals; score the busiest window
RHYTHM_MIN_CONN = 10
RHYTHM_MAX_CV = 0.2


def _flow_hosts(ev, ctx):
    """{(src, day): [flow events]} for scored days, hosts with enough flows."""
    per = defaultdict(list)
    for e in ev:
        if e["class_uid"] == 4001 and e.get("src_ip") and e.get("dst_ip") and e["day"] >= ctx["first_scored_day"]:
            per[(e["src_ip"], e["day"])].append(e)
    return {k: v for k, v in per.items() if len(v) >= FLOW_MIN_FLOWS}


def _robust_outliers(vals: dict) -> dict:
    """{key: value} within one day -> {key: z} for keys that pass both gates."""
    if len(vals) < 5:
        return {}
    xs = sorted(vals.values())
    med = xs[len(xs) // 2]
    mad = sorted(abs(x - med) for x in xs)[len(xs) // 2] or 1e-9
    k = max(FLOW_TOP_MIN, int(FLOW_TOP * len(xs)))
    cut = xs[-k]
    out = {}
    for key in sorted(vals):
        z = (vals[key] - med) / (1.4826 * mad)
        if z >= FLOW_Z and vals[key] >= cut and vals[key] > med:
            out[key] = round(z, 3)
    return out


def _peer_feature(ev, ctx, name, feature):
    hosts = _flow_hosts(ev, ctx)
    by_day = defaultdict(dict)
    for (src, day), fl in sorted(hosts.items()):
        # the host's value = its busiest FLOW_WINDOW_S window (windows with
        # too few flows to judge are skipped; the whole day is a window too)
        wins = defaultdict(list)
        for e in fl:
            if e.get("epoch") is not None:
                wins[int(float(e["epoch"]) // FLOW_WINDOW_S)].append(e)
        cands = [fl] + [w for _k, w in sorted(wins.items()) if len(w) >= FLOW_MIN_FLOWS // 5]
        vals = [x for x in (feature(src, w, hosts, day) for w in cands) if x is not None]
        if vals:
            by_day[day][src] = max(vals)
    out = []
    for day in sorted(by_day):
        for src, z in _robust_outliers(by_day[day]).items():
            out.append(_f(name, src, day, z, {"value": by_day[day][src], "z": z, "peers": len(by_day[day])}))
    return out


@detector("FLOW_FANOUT", {4001: ("src_ip", "dst_ip")}, "T1046", "Discovery",
          "DS0029 Network Traffic Flow", "breadth")
def flow_fanout(ev, ctx):
    return _peer_feature(ev, ctx, "FLOW_FANOUT", lambda s, fl, h, d: len({e["dst_ip"] for e in fl}))


@detector("FLOW_PORTS", {4001: ("src_ip", "dst_port")}, "T1046", "Discovery",
          "DS0029 Network Traffic Flow", "breadth")
def flow_ports(ev, ctx):
    return _peer_feature(ev, ctx, "FLOW_PORTS",
                         lambda s, fl, h, d: len({e.get("dst_port") for e in fl if e.get("dst_port") is not None}) or None)


@detector("FLOW_NORESP", {4001: ("src_ip", "dst_ip", "bytes_in")}, "T1046", "Discovery",
          "DS0029 Network Traffic Flow", "failure")
def flow_noresp(ev, ctx):
    def share(s, fl, h, d):
        known = [e for e in fl if "bytes_in" in e]
        if len(known) < FLOW_MIN_FLOWS:
            return None
        return round(sum(1 for e in known if e["bytes_in"] == 0) / len(known), 6)
    return _peer_feature(ev, ctx, "FLOW_NORESP", share)


@detector("FLOW_RHYTHM", {4001: ("src_ip", "dst_ip", "epoch")}, "T1071.001", "Command and Control",
          "DS0029 Network Traffic Flow", "periodicity")
def flow_rhythm(ev, ctx):
    def pairs(s, fl, h, d):
        times = defaultdict(list)
        for e in fl:
            if e.get("epoch") is not None:
                times[e["dst_ip"]].append(float(e["epoch"]))
        n = 0
        for dst in sorted(times):
            ts = sorted(times[dst])
            if len(ts) < RHYTHM_MIN_CONN:
                continue
            gaps = [b - a for a, b in zip(ts, ts[1:]) if b > a]
            if len(gaps) < RHYTHM_MIN_CONN - 1:
                continue
            m = sum(gaps) / len(gaps)
            sd = (sum((g - m) ** 2 for g in gaps) / len(gaps)) ** 0.5
            if m > 0 and sd / m <= RHYTHM_MAX_CV:
                n += 1
        return n
    return _peer_feature(ev, ctx, "FLOW_RHYTHM", pairs)


@detector("FLOW_RARE", {4001: ("src_ip", "dst_ip")}, "T1071", "Command and Control",
          "DS0029 Network Traffic Flow", "rarity")
def flow_rare(ev, ctx):
    def rare(s, fl, hosts, d):
        users = defaultdict(set)
        for (src, day), f2 in hosts.items():
            if day == d:
                for e in f2:
                    users[e["dst_ip"]].add(src)
        return sum(1 for dst in {e["dst_ip"] for e in fl} if users[dst] == {s})
    return _peer_feature(ev, ctx, "FLOW_RARE", rare)


def run(events: list, first_scored_day: str, enabled: list) -> list:
    ctx = {"first_scored_day": first_scored_day}
    out = []
    for name in sorted(enabled):
        needs = DETECTORS[name]["needs"]
        # Degrade safely: a detector only ever sees events of its classes
        # that carry every attribute it reads (a source may emit the
        # attribute on 60% of events; the other 40% are skipped, never
        # crash and never guessed).
        sub = [e for e in events if e["class_uid"] not in needs
               or all(e.get(a) not in (None, "") for a in needs[e["class_uid"]])]
        out += DETECTORS[name]["fn"](sub, ctx)
    out.sort(key=lambda f: (f["day"], f["entity"], f["detector"], f["sub"], json.dumps(f["evidence"], sort_keys=True)))
    return out


AGNOSTIC_VERDICT_VERSION = "agnostic-verdict-1.0.0"


def verdict(case: dict, change_tickets=frozenset(), day_index: int | None = None) -> dict:
    """v14 P-AGNVERDICT (PREREG-v14-ADDENDUM-12): the code verdict for one
    agnostic case, a fixed decision table evaluated in order:
    1. benign_explained / change_ticket: the entity is a host ("host:X" or
       a bare name) and (X, day_index) is in change_tickets (registry-bound
       only; auto-clear stays disabled, so nothing is closed by code);
    2. malicious / rule_corroborated: a frozen rule anchored the case and
       2+ families fired;
    3. suspicious / rule_anchor: a frozen rule anchored the case;
    4. suspicious / three_families: 3+ families;
    5. needs_human / corroborated: otherwise.
    Returns {"verdict", "reason", "confidence"}."""
    ent = case["entity"]
    host = ent[5:] if ent.startswith("host:") else ent
    if day_index is not None and (host, day_index) in change_tickets:
        return {"verdict": "benign_explained", "reason": "change_ticket", "confidence": "high"}
    fams = case["families"]
    if case["anchor"] == "rule" and len(fams) >= 2:
        return {"verdict": "malicious", "reason": "rule_corroborated", "confidence": "high"}
    if case["anchor"] == "rule":
        return {"verdict": "suspicious", "reason": "rule_anchor", "confidence": "medium"}
    if len(fams) >= 3:
        return {"verdict": "suspicious", "reason": "three_families", "confidence": "medium"}
    return {"verdict": "needs_human", "reason": "corroborated", "confidence": "medium"}


def cases(findings: list) -> list:
    """Umbra surfacing rule: an entity-day becomes a case when a RULE
    family finding fires, or 2+ independent families fire."""
    by = defaultdict(list)
    for f in findings:
        by[(f["entity"], f["day"])].append(f)
    out = []
    for (ent, day), fs in sorted(by.items()):
        fam = sorted({f["family"] for f in fs})
        claim = [f for f in fs if f["sub"] != "none"]
        # Support-only families (novelty, temporal, deny) corroborate a
        # claim-capable finding; two of them alone claim nothing and do
        # not open a case (found: novelty + off-hours surfaced a benign
        # host with no detection reason at all).
        if claim and ("rule" in fam or len(fam) >= 2):
            out.append({"entity": ent, "day": day, "families": fam,
                        "reasons": sorted({(f["detector"], f["sub"]) for f in fs}),
                        "anchor": "rule" if "rule" in fam else "corroborated"})
    return out

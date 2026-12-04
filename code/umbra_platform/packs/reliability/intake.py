"""Log-source agnostic intake for the reliability (SRE) pack
(PREREG-PLATFORM-P5, P-RELAGN).

Raw lines in any container umbra_core.infer can sniff (JSON, CSV/TSV/PSV,
key=value, syslog key=value) -> per-service daily rollup rows, the input
of pack.assemble. Two steps, like infer's onboarding: scan() proposes a
mapping (field -> SRE role) with its sha256; apply() uses a mapping only
with that hash as approval, so nothing is guessed silently at run time.

Field roles come from public vocabularies, matched on the normalised key
(full key and last dotted segment) and confirmed by the value type:
OpenTelemetry semantic conventions (service.name, http.response.status_code,
http.server.request.duration), Kubernetes events (involvedObject.name,
reason, lastTimestamp), Prometheus naming (*_total, *_bytes, *_seconds),
nginx/Apache access logs (status, request_time, upstream_response_time),
ECS (service.name, log.level, event.duration).

Record kinds (one line may be several):
- request:   a status code or log level, no request count -> 1 request,
             error when status >= 500 or level error/fatal/critical,
             latency sample when present;
- aggregate: a request count (+ error count, + p99) -> sums; p99 = max of
             the reported p99s of the day (a conservative daily p99);
- gauge:     memory, memory limit, disk free/size, certificate days left ->
             daily max memory, max limit, min free, max size, min days left;
- event:     an event reason/message -> OOM kill (oom + restart + crash),
             crash/back-off (restart + crash), restart/killing (restart),
             deploy/rollout/scaling (deploy).
A measurement a source does not carry stays ABSENT in the rows (pack
v0.2.0 runs no detector on absent inputs). Event counters are 0 on days
without events only when the source carries events at all.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from datetime import date

from umbra_core import infer as I

INTAKE_VERSION = "reliability-intake-1.1.0"   # 1.1.0: vendor prefixes, 5xx counters, latency unit by magnitude, slash dates
ROLE_MIN_SHARE = 0.80

# normalised key (lowercase alnum) -> role; tried on the full key and on
# its last dotted segment.
_LEX = [
    ("time", r"^(ts|time|timestamp|eventtime|lasttimestamp|firsttimestamp|eventtimestamp|datetime|"
             r"logtime|at|observedtimestamp|timeunixnano|date|when)$"),
    ("service", r"^(service|servicename|svc|app|appname|application|job|container|containername|"
                r"deployment|workload|component|involvedobjectname|kubernetescontainername|"
                r"k8scontainername|k8sdeploymentname|serviceid|upstream)$"),
    ("status", r"^(status|statuscode|httpstatus|httpstatuscode|responsecode|code|"
               r"httpresponsestatuscode|scstatus)$"),
    ("level", r"^(level|loglevel|severity|severitytext|lvl|sev)$"),
    ("latency_ms", r"^(latencyms|durationms|responsetimems|elapsedms|tookms|latency|duration|"
                   r"responsetime|elapsed|took|rt)$"),
    ("latency_s", r"^(requesttime|upstreamresponsetime|durationseconds|latencyseconds|"
                  r"httpserverrequestduration|eventduration)$"),
    ("requests", r"^(requests|requestcount|reqs|hits|httprequeststotal|requeststotal|httprequests|"
                 r"count)$"),
    ("errors", r"^(errors|errorcount|errs|failures|errorstotal|httperrorstotal|http5xx|status5xx|"
               r"errorrequests)$"),
    ("p99_ms", r"^(p99|p99ms|latencyp99|latencyp99ms|p99latency|p99latencyms|durationp99ms)$"),
    ("mem_mb", r"^(memmb|memorymb|rssmb|memmaxmb|memorymaxmb|workingsetmb|memusedmb|memoryrssmb|"
               r"memoryusagemb|containermemoryworkingsetmb)$"),
    ("mem_bytes", r"^(membytes|memorybytes|rssbytes|workingsetbytes|containermemoryworkingsetbytes|"
                  r"memoryusagebytes|processresidentmemorybytes)$"),
    ("mem_limit_mb", r"^(memlimitmb|memorylimitmb|limitmb|containerspecmemorylimitmb)$"),
    ("mem_limit_bytes", r"^(memlimitbytes|memorylimitbytes|containerspecmemorylimitbytes)$"),
    ("disk_free_gb", r"^(diskfreegb|freegb|diskavailablegb|availgb|fsavailgb|fsavailablegb|"
                     r"nodefilesystemavailgb)$"),
    ("disk_free_bytes", r"^(diskfreebytes|fsavailbytes|nodefilesystemavailbytes|availbytes)$"),
    ("disk_size_gb", r"^(disksizegb|disktotalgb|sizegb|fssizegb|totalgb|nodefilesystemsizegb)$"),
    ("disk_size_bytes", r"^(disksizebytes|fssizebytes|nodefilesystemsizebytes)$"),
    ("cert_days_left", r"^(certdaysleft|certdays|daysleft|daystoexpiry|certexpirydays|daysuntilexpiry|"
                       r"sslcertdaysleft|probesslearliestcertexpirydays)$"),
    ("reason", r"^(reason|eventreason|message|msg|event|eventtype|action|note)$"),
]
_LEX = [(r, re.compile(x)) for r, x in _LEX]
_NUMERIC = ("int", "float")
_ROLE_TYPES = {
    "time": ("iso_ts", "epoch_s", "epoch_ms", "syslog_ts", "slash_ts"), "service": ("word", "fqdn"),
    "status": ("http_status",), "latency_ns": _NUMERIC,
    "level": ("word",), "latency_ms": _NUMERIC, "latency_s": _NUMERIC, "requests": ("count",),
    "errors": ("count",), "p99_ms": _NUMERIC, "mem_mb": _NUMERIC, "mem_bytes": _NUMERIC,
    "mem_limit_mb": _NUMERIC, "mem_limit_bytes": _NUMERIC, "disk_free_gb": _NUMERIC,
    "disk_free_bytes": _NUMERIC, "disk_size_gb": _NUMERIC, "disk_size_bytes": _NUMERIC,
    "cert_days_left": ("int",), "reason": ("word", "free", "dotted_action"),
}
_ERR_LEVEL = re.compile(r"(?i)^(error|err|fatal|critical|crit|emerg|alert)$")
EVENT_RULES = (            # first match wins, evaluated on the reason text
    ("oom", re.compile(r"(?i)(oom.?kill|oomkilled|out of memory)")),
    ("crash", re.compile(r"(?i)(crashloop|back.?off|crash|exit(ed)? (code|status) [1-9]|error exit|"
                         r"terminated.*error|failed container)")),
    ("deploy", re.compile(r"(?i)(scalingreplicaset|rollout|deploy|release|upgrade)")),
    ("restart", re.compile(r"(?i)(restart|killing|started container|pulled|recreat)")),
)


def _keys(k: str) -> tuple:
    full = re.sub(r"[^a-z0-9]", "", k.lower())
    last = re.sub(r"[^a-z0-9]", "", k.lower().split(".")[-1])
    return full, last


_SRE_PREFIX = re.compile(r"^(target|aws|elb|alb|lb|http|edge|origin|backend|upstream|client|server|request|"
                         r"response|code)(?=[a-z0-9])")


def _role_of_key(k: str) -> list:
    full, last = _keys(k)
    out = [r for r, rx in _LEX if rx.match(full) or rx.match(last)]
    if out:
        return out
    # v1.0 (unknown SRE formats): vendors stack prefixes (CloudWatch
    # TargetResponseTime, HTTPCode_Target_5XX_Count); a 5xx counter is errors
    if re.search(r"5xx", full) and re.search(r"(count|total|sum)$", full):
        return ["errors"]
    s = last
    for _ in range(3):
        s2 = _SRE_PREFIX.sub("", s)
        if s2 == s:
            break
        s = s2
        out = [r for r, rx in _LEX if rx.match(s)]
        if out:
            return out
    return []


_UNIT_SUFFIX = re.compile(r"(ms|millis|milliseconds|seconds|secs|sec|us|micros|ns|nanos|nanoseconds)$")


def _latency_unit(key: str, values: list) -> tuple:
    """(role, why) for a latency key WITHOUT a unit in its name, from the
    magnitude of its values: median >= 1e6 is nanoseconds (Datadog / OTel
    span duration: 1e6 ms would be a 17 minute request), median < 30 with
    fractional values is seconds (CloudWatch TargetResponseTime), else
    milliseconds. Keys with a unit in the name are never re-read.
    Review finding: small fractional values (0.8) may be ms OR seconds, so
    they are NOT guessed: the field is left unused (role "") with a note."""
    nums = sorted(x for x in (_num(v) for v in values) if x is not None)
    if not nums:
        return "latency_ms", ""
    med = nums[len(nums) // 2]
    if med >= 1e6:
        return "latency_ns", f"unit inferred: median {med:.3g} is implausible as ms; read as nanoseconds"
    if med < 30 and any(x != int(x) for x in nums):
        return "", (f"unit unknown: median {med:.3g} with fractions could be ms or seconds; "
                    f"not used (rename the field with its unit, e.g. _ms or _seconds)")
    return "latency_ms", ""


_SCI = re.compile(r"^-?\d+(\.\d+)?[eE][-+]?\d+$")


def _typed(v: str) -> set:
    t = I.value_types(v)
    if " " in v.strip():
        t.add("free")
    if _SCI.match(v.strip()):      # P6: exporters write tiny ratios as 9.59e-07
        t.add("float")
    return t


def _sniff(lines: list) -> dict:
    """infer.sniff, plus one fallback infer does not have: a small
    delimited file (fewer than 3 delimiters per line, e.g. time,app,reason)
    whose every sampled line has the same number (>= 1) of one delimiter is
    CSV/TSV/PSV with the first line as header when it is not numeric."""
    sn = I.sniff(lines)
    if sn.get("container") not in (None, "unknown", "freetext"):
        return sn
    sample = [ln.strip() for ln in lines if ln.strip()][:500]
    for d, name in ((",", "csv"), ("	", "tsv"), ("|", "psv")):
        counts = {ln.count(d) for ln in sample}
        if sample and len(counts) == 1 and min(counts) >= 1:
            first = I._split(sample[0], d)
            hdr = first if not any(I.value_types(c) & {"int", "float", "iso_ts"} for c in first) else None
            return {"container": name, "delimiter": d, "header": hdr}
    return sn


def scan(text: str, source_name: str, date_order: str | None = None) -> dict:
    """Propose a field -> role mapping for one source (deterministic)."""
    lines = text.splitlines()
    sn = _sniff(lines)
    recs = I.records(lines, sn)
    share = defaultdict(Counter)
    nonempty = Counter()
    values = defaultdict(list)
    for _n, r in recs[:I.SAMPLE_MAX]:
        for k, v in r.items():
            if k.startswith("_") or v is None or str(v).strip() == "":
                continue
            nonempty[k] += 1
            if len(values[k]) < 2000:
                values[k].append(str(v))
            for t in _typed(str(v)):
                share[k][t] += 1
    roles, taken, notes = {}, set(), {}
    for k in sorted(nonempty):
        for role in _role_of_key(k):
            if role in taken:
                continue
            ok = sum(share[k][t] for t in _ROLE_TYPES[role] if t in share[k])
            if ok and max(share[k][t] for t in _ROLE_TYPES[role] if t in share[k]) >= ROLE_MIN_SHARE * nonempty[k]:
                if role == "latency_ms" and not _UNIT_SUFFIX.search(_keys(k)[1]):
                    role, why = _latency_unit(k, values[k])
                    if why:
                        notes[k] = why
                    if not role:
                        break
                if role in taken:
                    continue
                roles[k] = role
                taken.add(role)
                break
    kinds = []
    rs = set(roles.values())
    if "requests" in rs:
        kinds.append("aggregate")
    elif rs & {"status", "level"}:
        kinds.append("request")
    if rs & {"mem_mb", "mem_bytes", "mem_limit_mb", "mem_limit_bytes", "disk_free_gb", "disk_free_bytes",
             "disk_size_gb", "disk_size_bytes", "cert_days_left"}:
        kinds.append("gauge")
    if "reason" in rs and "requests" not in rs:
        kinds.append("event")
    missing = [x for x in ("time", "service") if x not in rs]
    m = {"intake_version": INTAKE_VERSION, "source": source_name, "container": sn["container"],
         "delimiter": sn.get("delimiter"), "header": sn.get("header"),
         "roles": dict(sorted(roles.items())), "kinds": kinds,
         "needs_review": bool(missing) or not kinds, "missing": missing}
    if notes:
        m["unit_notes"] = dict(sorted(notes.items()))
    tk = next((k for k, r in roles.items() if r == "time"), None)
    if tk and share[tk].get("slash_ts", 0) >= ROLE_MIN_SHARE * nonempty[tk]:
        order, ambiguous = ((date_order, False) if date_order in ("mdy", "dmy")
                            else I._date_order(values[tk]))
        m["date_order"] = order
        if ambiguous:
            # review finding: an undecidable day/month order must not be
            # applied silently; re-scan with date_order="dmy" / "mdy"
            m["date_order_ambiguous"] = True
            m["needs_review"] = True
    m["sha256"] = mapping_hash(m)
    return m


def well_formed(m) -> bool:
    """A mapping must have the shape scan() produces before it is used
    (v1.0: a self-hashed but malformed mapping is refused, not crashed on)."""
    return (isinstance(m, dict) and isinstance(m.get("roles"), dict)
            and all(isinstance(k, str) and isinstance(v, str) for k, v in m["roles"].items())
            and isinstance(m.get("kinds"), (list, tuple)) and isinstance(m.get("container"), str)
            and isinstance(m.get("source", ""), str))


def mapping_hash(m: dict) -> str:
    body = {k: v for k, v in m.items() if k != "sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _num(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) else None


def _p99(samples: list) -> float:
    s = sorted(samples)
    return s[max(0, math.ceil(0.99 * len(s)) - 1)]        # nearest rank


def apply(sources: list, base_date: str, slos: dict | None = None) -> dict:
    """sources: [(text, mapping, approval)] -> {"rows", "status", "refused",
    "unparsed"}. A mapping is used only when approval == its sha256 and the
    mapping is unedited; otherwise that source is refused (counted)."""
    b0 = date.fromisoformat(base_date)
    acc = defaultdict(lambda: defaultdict(list))
    has_events = False
    refused, unparsed, used = [], 0, []
    for text, m, approval in sources:
        if (not well_formed(m) or approval != m.get("sha256") or mapping_hash(m) != m.get("sha256")
                or m.get("needs_review") or "time" not in m["roles"].values()
                or "service" not in m["roles"].values()):
            refused.append(str(m.get("source")) if isinstance(m, dict) else "?")
            continue
        used.append(m["source"])
        lines = text.splitlines()
        sn = {"container": m["container"], "delimiter": m.get("delimiter"), "header": m.get("header")}
        inv = {r: k for k, r in m["roles"].items()}
        has_events = has_events or "event" in m["kinds"]
        for _n, r in I.records(lines, sn):
            ts = I._ts(r.get(inv["time"], ""), b0.year, m.get("date_order", "mdy")) if r else None
            svc = str(r.get(inv["service"], "")).strip() if r else ""
            if ts is None or not svc:
                unparsed += 1
                continue
            day = (date.fromisoformat(ts[0]) - b0).days
            a = acc[(svc, day)]

            def g(role):
                return r.get(inv[role]) if role in inv else None
            if "aggregate" in m["kinds"]:
                a["requests"].append(int(_num(g("requests")) or 0))
                if "errors" in inv:
                    a["errors"].append(int(_num(g("errors")) or 0))
                if "p99_ms" in inv and _num(g("p99_ms")) is not None:
                    a["p99_rep"].append(_num(g("p99_ms")))
            elif "request" in m["kinds"]:
                st, lv = _num(g("status")), g("level")
                a["requests"].append(1)
                a["errors"].append(int((st is not None and st >= 500) or bool(lv and _ERR_LEVEL.match(str(lv)))))
                lat = _num(g("latency_ms"))
                if lat is None and _num(g("latency_s")) is not None:
                    lat = _num(g("latency_s")) * 1000.0
                if lat is None and _num(g("latency_ns")) is not None:
                    lat = _num(g("latency_ns")) / 1e6
                if lat is not None:
                    a["lat"].append(lat)
            if "gauge" in m["kinds"]:
                for role, key, scale in (("mem_mb", "mem", 1.0), ("mem_bytes", "mem", 1 / 2 ** 20),
                                         ("mem_limit_mb", "lim", 1.0), ("mem_limit_bytes", "lim", 1 / 2 ** 20),
                                         ("disk_free_gb", "free", 1.0), ("disk_free_bytes", "free", 1 / 2 ** 30),
                                         ("disk_size_gb", "size", 1.0), ("disk_size_bytes", "size", 1 / 2 ** 30),
                                         ("cert_days_left", "cert", 1.0)):
                    x = _num(g(role))
                    if x is not None:
                        a[key].append(x * scale)
            if "event" in m["kinds"]:
                txt = str(g("reason") or "")
                for kind, rx in EVENT_RULES:
                    if rx.search(txt):
                        a["ev_" + kind].append(1)
                        break
    rows = []
    for (svc, day) in sorted(acc):
        a = acc[(svc, day)]
        row = {"service": svc, "day": day}
        if a["requests"]:
            row["requests"] = sum(a["requests"])
            if a["errors"]:
                row["errors"] = sum(a["errors"])
        if a["p99_rep"]:
            row["p99_ms"] = max(a["p99_rep"])
        elif a["lat"]:
            row["p99_ms"] = round(_p99(a["lat"]), 3)
        if a["mem"]:
            row["mem_max_mb"] = round(max(a["mem"]), 3)
        if a["lim"]:
            row["mem_limit_mb"] = round(max(a["lim"]), 3)
        if a["free"]:
            row["disk_free_gb"] = round(min(a["free"]), 4)
        if a["size"]:
            row["disk_size_gb"] = max(a["size"])
        if a["cert"]:
            row["cert_days_left"] = int(min(a["cert"]))
        if has_events:
            oom, crash, rst, dep = (len(a["ev_oom"]), len(a["ev_crash"]), len(a["ev_restart"]), len(a["ev_deploy"]))
            row.update({"oom_kills": oom, "crash_restarts": oom + crash, "restarts": oom + crash + rst,
                        "deploys": dep})
        if slos and svc in slos:
            row["slo"] = slos[svc]
        rows.append(row)
    return {"intake_version": INTAKE_VERSION, "rows": rows, "sources_used": used, "refused": refused,
            "unparsed": unparsed, "status": "OK" if not refused else "PARTIAL"}

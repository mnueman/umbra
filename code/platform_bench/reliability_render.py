"""PREREG-PLATFORM-P5 bench: the reliability world's daily rows rendered as
raw logs, so the log-source agnostic intake can be checked against the
rows it must reproduce.

Per layout, two sources (a source = one file with one schema):
- "metrics": one line per service per hour: requests and errors split
  exactly over 24 hours, the day's p99 in one hour (lower values in the
  rest), memory (the day's max in one hour), memory limit, disk free (the
  day's value in one hour, higher in the rest), disk size, certificate
  days left;
- "events": orchestrator events, one line per restart (OOMKilled for OOM
  kills, BackOff for other failure restarts, Killing for planned
  restarts) and one ScalingReplicaSet line per deploy day.
traffic_only=True renders only the traffic fields (criterion 3).
Key names follow public conventions (OpenTelemetry, Kubernetes events,
Prometheus, nginx/ECS); each layout uses a different set.
"""
from __future__ import annotations

import json
from datetime import date, timedelta

BASE_DATE = "2026-11-02"
LAYOUTS = ("json", "csv", "kv", "syslog_kv")

# per layout: role -> key name
KEYS = {
    "json": {"time": "@timestamp", "service": "service.name", "requests": "http.requests",
             "errors": "http.errors", "p99": "latency_p99_ms", "mem": "memory.rss_mb",
             "lim": "memory.limit_mb", "free": "disk.free_gb", "size": "disk.size_gb",
             "cert": "tls.cert_days_left"},
    "csv": {"time": "timestamp", "service": "app", "requests": "requests", "errors": "errors",
            "p99": "p99_ms", "mem": "mem_mb", "lim": "mem_limit_mb", "free": "disk_free_gb",
            "size": "disk_size_gb", "cert": "cert_days_left"},
    "kv": {"time": "ts", "service": "svc", "requests": "http_requests_total", "errors": "http_errors_total",
           "p99": "p99", "mem": "container_memory_working_set_bytes", "lim": "container_spec_memory_limit_bytes",
           "free": "node_filesystem_avail_bytes", "size": "node_filesystem_size_bytes",
           "cert": "probe_ssl_earliest_cert_expiry_days"},
    "syslog_kv": {"time": None, "service": "service", "requests": "reqs", "errors": "errs",
                  "p99": "p99_ms", "mem": "rss_mb", "lim": "limit_mb", "free": "fs_avail_gb",
                  "size": "fs_size_gb", "cert": "days_to_expiry"},
}
EVENT_KEYS = {"json": ("lastTimestamp", "involvedObject.name", "reason"),
              "csv": ("time", "deployment", "reason"),
              "kv": ("ts", "app", "reason"),
              "syslog_kv": (None, "service", "reason")}
_MON = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _split(n: int, parts: int = 24) -> list:
    q, r = divmod(int(n), parts)
    return [q + (1 if h < r else 0) for h in range(parts)]


def _ts(d: int, h: int, minute: int = 0, sec: int = 0) -> str:
    dt = date.fromisoformat(BASE_DATE) + timedelta(days=d)
    return f"{dt.isoformat()}T{h:02d}:{minute:02d}:{sec:02d}Z"


def _syslog(d: int, h: int, minute: int, sec: int, host: str, app: str, msg: str) -> str:
    dt = date.fromisoformat(BASE_DATE) + timedelta(days=d)
    return f"<14>{_MON[dt.month - 1]} {dt.day:2d} {h:02d}:{minute:02d}:{sec:02d} {host} {app}: {msg}"


def _metric_values(row: dict, h: int, traffic_only: bool) -> dict:
    peak_h = 14
    v = {"requests": _split(row["requests"])[h], "errors": _split(row["errors"])[h],
         "p99": row["p99_ms"] if h == peak_h else round(row["p99_ms"] * (0.6 + 0.01 * h), 3)}
    if not traffic_only:
        v.update({
            "mem": row["mem_max_mb"] if h == peak_h else round(row["mem_max_mb"] * (0.85 + 0.002 * h), 3),
            "lim": row["mem_limit_mb"],
            "free": row["disk_free_gb"] if h == 23 else round(row["disk_free_gb"] + 0.5 + 0.01 * (23 - h), 4),
            "size": row["disk_size_gb"], "cert": row["cert_days_left"]})
    return v


def render(rows: list, layout: str, traffic_only: bool = False) -> dict:
    """-> {"metrics": text, "events": text or None}"""
    K = KEYS[layout]
    order = ["time", "service", "requests", "errors", "p99"] + ([] if traffic_only else
                                                                ["mem", "lim", "free", "size", "cert"])
    out = []
    if layout == "csv":
        out.append(",".join(K[k] for k in order))
    for row in sorted(rows, key=lambda r: (r["day"], r["service"])):
        for h in range(24):
            v = _metric_values(row, h, traffic_only)
            if layout == "kv":
                v = dict(v)
                if not traffic_only:
                    v["mem"] = int(round(v["mem"] * 2 ** 20))
                    v["lim"] = int(round(v["lim"] * 2 ** 20))
                    v["free"] = int(round(v["free"] * 2 ** 30))
                    v["size"] = int(round(v["size"] * 2 ** 30))
            vals = {"time": _ts(row["day"], h), "service": row["service"], **v}
            if layout == "json":
                out.append(json.dumps({K[k]: vals[k] for k in order}, sort_keys=False))
            elif layout == "csv":
                out.append(",".join(str(vals[k]) for k in order))
            elif layout == "kv":
                out.append(" ".join(f"{K[k]}={vals[k]}" for k in order))
            else:
                msg = " ".join(f"{K[k]}={vals[k]}" for k in order if k != "time")
                out.append(_syslog(row["day"], h, 0, 0, "metrics01", "rollup", msg))
    res = {"metrics": "\n".join(out) + "\n", "events": None}
    if traffic_only:
        return res
    tk, sk, rk = EVENT_KEYS[layout]
    ev = [",".join((tk, sk, rk))] if layout == "csv" else []
    for row in sorted(rows, key=lambda r: (r["day"], r["service"])):
        reasons = (["OOMKilled"] * row["oom_kills"] + ["BackOff"] * (row["crash_restarts"] - row["oom_kills"])
                   + ["Killing"] * (row["restarts"] - row["crash_restarts"]) + ["ScalingReplicaSet"] * row["deploys"])
        for i, reason in enumerate(reasons):
            minute, sec = divmod(i % 3600, 60)
            t = _ts(row["day"], 10, minute, sec)
            if layout == "json":
                ev.append(json.dumps({tk: t, "involvedObject": {"name": row["service"], "kind": "Pod"}, rk: reason}))
            elif layout == "csv":
                ev.append(f"{t},{row['service']},{reason}")
            elif layout == "kv":
                ev.append(f"{tk}={t} {sk}={row['service']} {rk}={reason}")
            else:
                ev.append(_syslog(row["day"], 10, minute, sec, "k8s01", "kube-events",
                                  f"{sk}={row['service']} {rk}={reason}"))
    res["events"] = "\n".join(ev) + "\n" if ev else ""
    return res

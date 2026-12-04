"""Reliability (SRE) pack, MVP: the daily path (PREREG-PLATFORM-P2).

Input: one row per service per day, the rollups a metric store already
computes: {"service", "day", "requests", "errors", "p99_ms", "mem_max_mb",
"mem_limit_mb", "restarts", "oom_kills", "disk_free_gb", "disk_size_gb",
"cert_days_left", "deploys", "slo"}. assemble() turns them into core
Records with history features; the core calibrates, aggregates risk and
gates on independent families exactly as it does for security.

Channels (where the evidence comes from): slo (the SLI pipeline), metrics
(resource and RED metrics), orchestrator (restarts, OOM kills), deploy (the
CD system), certs (certificate inventory). Families (the independence
units): BURN, ERR, LAT, SAT, LIFE, CAP, CHG.

Gate: risk >= 20, >= 2 families, >= 1 channel. Single-family evidence
(a lone latency drift, a lone certificate expiry) goes to the watchlist,
by design; route the watchlist to a ticket queue.
"""
from __future__ import annotations

from collections import defaultdict
from statistics import median

from ...core.spec import DetectorSpec, GateSpec, PackSpec, Record, ScoringSpec

PACK_VERSION = "reliability-0.2.0"   # 0.2.0: absent measurements stay absent (PREREG-PLATFORM-P5)
DEFAULT_SLO = 0.999
RELIABILITY_NUMERIC = ("requests", "errors", "p99_ms", "mem_max_mb", "mem_limit_mb", "restarts", "crash_restarts",
                       "oom_kills", "disk_free_gb", "disk_size_gb", "cert_days_left", "deploys", "slo")                    # a target from configuration, never read from logs
LEAK_NET_RATIO = 1.25        # a leak: today >= 1.25 x the median daily max of the previous 14 days
RESTART_MIN_HISTORY = 3       # earlier days of the same kind needed before restarts are judged
GROWTH_MIN_PCT = 1.0          # a day counts as memory growth at >= 1% over the previous day
LEAK_MIN_DAYS = 4             # consecutive growth days before the leak detector reads
FORECAST_HORIZON_DAYS = 14    # disk forecast reads when full within this many days
CERT_WARN_DAYS = 7
# v0.1.1 (dev seed only; PLATFORM-NOTES.md): three causes of false
# positives found on dev seed 20261220.
DEPLOY_MIN_DELTA = 1.0        # a deploy regression: the error-ratio change exceeds unchanged peers' by >= 1.0
NOVELTY_SD = 3.0              # 3-sigma rule for continuous metrics (2 sigma fires on noise)


def _slope(ys: list) -> float:
    n = len(ys)
    if n < 2:
        return 0.0
    xm, ym = (n - 1) / 2, sum(ys) / n
    den = sum((i - xm) ** 2 for i in range(n))
    return sum((i - xm) * (y - ym) for i, y in enumerate(ys)) / den


def assemble(rows: list, train_days: int = 30, n_days: int = 60) -> dict:
    """Daily rollups -> the core's world dict. History features per
    service (computed from that service's earlier days only), plus one
    fleet feature: the deploy diff-in-diff (a deploying service's error
    ratio change against the median change of services that did not
    deploy that day)."""
    # v0.2.0 (PREREG-PLATFORM-P5): a measurement the source does not carry
    # is ABSENT (key missing or None), never zero: the features built from
    # it are not set and the detectors that read them do not run. Rows
    # carrying every field compute exactly as v0.1.5 did.
    def has(r, *ks):
        return all(r.get(k) is not None for k in ks)
    from ...core.sanitize import sanitize_rows
    san = {}
    rows = sanitize_rows(rows, "service", RELIABILITY_NUMERIC, may_be_negative=("cert_days_left",), report=san)
    by_svc = defaultdict(dict)
    for r in rows:
        if 0 <= int(r["day"]) < n_days:
            by_svc[str(r["service"])][int(r["day"])] = r
    err = {s: {d: r["errors"] / max(1, r["requests"]) for d, r in days.items() if has(r, "errors", "requests")}
           for s, days in by_svc.items()}
    change = defaultdict(dict)
    for s, days in err.items():
        for d, e in days.items():
            if d - 1 in days:
                change[d][s] = e / max(days[d - 1], 1e-6)
    peer_med = {}
    for d, ch in change.items():
        peers = [v for s, v in ch.items() if not by_svc[s][d].get("deploys")]   # absent = no deploy seen
        peer_med[d] = median(peers) if peers else 1.0
    recs = []
    for s in sorted(by_svc):
        days = by_svc[s]
        growth = 0
        for d in sorted(days):
            r = days[d]
            f = {}
            if d in err[s]:
                e = err[s][d]
                f["err_ratio"] = round(e, 6)
                win = [days[x] for x in range(d - 2, d + 1) if x in days and has(days[x], "errors", "requests")]
                bad = sum(x["errors"] for x in win) / max(1, sum(x["requests"] for x in win))
                slo = r["slo"] if has(r, "slo") else DEFAULT_SLO
                f["burn3"] = round(bad / max(1e-9, 1 - float(slo)), 6)
            if has(r, "p99_ms"):
                f["p99_ms"] = float(r["p99_ms"])
            prev = days.get(d - 1)
            if has(r, "mem_max_mb"):
                growth = growth + 1 if prev and has(prev, "mem_max_mb") \
                    and r["mem_max_mb"] >= prev["mem_max_mb"] * (1 + GROWTH_MIN_PCT / 100) else 0
                f["mem_growth_days"] = growth
                last7 = [days[x]["mem_max_mb"] for x in range(d - 6, d + 1) if x in days and has(days[x], "mem_max_mb")]
                f["mem_growth_pct_7d"] = round(100 * (r["mem_max_mb"] / max(1.0, min(last7)) - 1), 6)
                # v0.1.5 (PREREG-PLATFORM-P2E): a leak stands well above the
                # recent typical level; post-deploy warm-ups come back down.
                prev14 = [days[x]["mem_max_mb"] for x in range(d - 14, d) if x in days and has(days[x], "mem_max_mb")]
                f["mem_net_ratio_14d"] = round(r["mem_max_mb"] / max(1.0, median(prev14)), 6) if prev14 else 0.0
            else:
                growth = 0
            if has(r, "oom_kills"):
                f["oom_kills"] = int(r["oom_kills"])
            if has(r, "restarts"):
                f["restarts"] = int(r["restarts"])
            if has(r, "disk_free_gb", "disk_size_gb"):
                free7 = [days[x]["disk_free_gb"] for x in range(d - 6, d + 1) if x in days and has(days[x], "disk_free_gb")]
                sl = _slope(free7)
                f["disk_days_to_full"] = round(r["disk_free_gb"] / -sl, 6) if sl < 0 else 1e9
                f["disk_used_frac"] = round(1 - r["disk_free_gb"] / max(1e-9, r["disk_size_gb"]), 6)
            if has(r, "cert_days_left"):
                f["cert_days_left"] = int(r["cert_days_left"])
            f["deploy"] = int(bool(r.get("deploys")))
            # deploy- and weekday-aware restart baseline (v0.1.2, PREREG-
            # PLATFORM-P2B): a rollout restarts pods by design and batch
            # jobs restart on a schedule, so compare with this service's
            # earlier days of the same kind (deploy or not, day of week).
            # Fewer than RESTART_MIN_HISTORY such days: no judgment.
            same = [days[x]["restarts"] for x in sorted(days)
                    if x < d and has(days[x], "restarts")
                    and bool(days[x].get("deploys")) == bool(r.get("deploys")) and x % 7 == d % 7]
            if has(r, "restarts"):
                f["restarts_excess"] = (max(0, int(r["restarts"]) - int(median(same)))
                                        if len(same) >= RESTART_MIN_HISTORY else 0)
            # v0.1.3 (PREREG-PLATFORM-P2C): when the source reports the
            # termination reason, only failure restarts (non-zero exit, OOM
            # kill) are evidence; planned restarts (rollouts, scheduled
            # jobs) are not. Rows without the field keep the rule above.
            if has(r, "crash_restarts"):
                f["crash_restarts"] = int(r["crash_restarts"])
                f["has_crash_field"] = 1
            f["deploy_diffdiff"] = round(max(0.0, change[d].get(s, 1.0) - peer_med.get(d, 1.0)
                                             - DEPLOY_MIN_DELTA), 6) \
                if r.get("deploys") and s in change[d] else 0.0
            recs.append(Record(key=f"svc:{s}", kind="service", day=d, f=f))
    recs.sort(key=lambda x: (x.day, x.key))
    return {"records": recs, "train_days": train_days, "n_days": n_days, "input_report": san}


def _det(id_, family, channel, raw, label, weight=1.5, novelty=False):
    return DetectorSpec(id=id_, family=family, channel=channel, raw=raw, label=lambda r, c, _l=label: _l,
                        kinds=("service",), weight=weight, novelty=novelty)


F = lambda r, k: r.f.get(k, 0)
DETECTORS = (
    _det("R_BURN", "BURN", "slo", lambda r, c: max(0.0, F(r, "burn3") - 1.0), "slo_burn_slow"),
    _det("R_ERR", "ERR", "metrics", lambda r, c: F(r, "err_ratio"), "error_rate_change", novelty=True),
    _det("R_LAT", "LAT", "metrics", lambda r, c: F(r, "p99_ms"), "latency_drift", novelty=True),
    _det("R_MEM_LEAK", "SAT", "metrics",
         lambda r, c: F(r, "mem_growth_pct_7d") if F(r, "mem_growth_days") >= LEAK_MIN_DAYS
         and F(r, "mem_net_ratio_14d") >= LEAK_NET_RATIO else 0.0,
         "memory_leak"),
    _det("R_OOM", "LIFE", "orchestrator", lambda r, c: float(F(r, "oom_kills")), "oom_kill"),
    _det("R_RESTARTS", "LIFE", "orchestrator", lambda r, c: float(F(r, "crash_restarts") if F(r, "has_crash_field") else F(r, "restarts_excess")),
         "crash_loop", novelty=True),
    _det("R_DISK_FORECAST", "CAP", "metrics",
         lambda r, c: max(0.0, (FORECAST_HORIZON_DAYS - F(r, "disk_days_to_full")) / FORECAST_HORIZON_DAYS)
         if "disk_days_to_full" in r.f else 0.0,
         "disk_fill_forecast"),
    _det("R_DISK_USED", "SAT", "metrics", lambda r, c: F(r, "disk_used_frac"), "disk_saturation", novelty=True),
    _det("R_CERT", "CAP", "certs",
         lambda r, c: float(CERT_WARN_DAYS + 1 - F(r, "cert_days_left"))
         if "cert_days_left" in r.f and F(r, "cert_days_left") <= CERT_WARN_DAYS else 0.0,
         "certificate_expiry", weight=2.5),
    _det("R_DEPLOY_REG", "CHG", "deploy", lambda r, c: F(r, "deploy_diffdiff"), "deploy_regression"),
)


def verdict(case: dict, world: dict) -> dict:
    """Code verdict: severity "page" when the SLO is burning, or a service is
    restarting with errors up; "ticket" otherwise. The schema verdict is
    always "suspicious" (the security words malicious / benign do not
    apply); nothing is ever closed by code."""
    fams = set(case["families"])
    if "BURN" in fams or ("LIFE" in fams and "ERR" in fams):
        return {"verdict": "suspicious", "reason": "page", "severity": "page"}
    return {"verdict": "suspicious", "reason": "ticket", "severity": "ticket"}


def pack() -> PackSpec:
    """The reliability pack."""
    return PackSpec(
        id="reliability", version=PACK_VERSION, detectors=DETECTORS,
        gate=GateSpec(t_surface=20.0, min_channels=1, channel_min_pct=0.95, min_families=2),
        scoring=ScoringSpec(daily_budget=8, novelty_sd=NOVELTY_SD), context=lambda w: {},
        group_of=lambda label: "Reliability", verdict=verdict, entity_kinds=("service",))

"""Harness (not product): the synthetic reliability world of
PREREG-PLATFORM-P2. 40 services, 60 days (0-29 baseline, 30-59 scored),
daily rollups per service, benign twins that look like incidents, and
labelled incidents (2 per type per seed). Deterministic per seed."""
from __future__ import annotations

import random

N_SVC, N_DAYS, TRAIN = 40, 60, 30
DEV_SEED, TEST_SEEDS = 20261220, (20261221, 20261222, 20261223)
CORROBORATED = ("memory_leak", "slow_burn", "deploy_regression", "disk_fill", "crash_loop")
SINGLE = ("cert_expiry", "latency_creep")


def generate(seed: int) -> tuple:
    """(rows, labels, twins): rows = daily rollups; labels = incidents
    {service, type, start, end}; twins = {(service, day): [twin tags]}."""
    rng = random.Random(seed)
    svcs = [f"svc-{i:02d}" for i in range(N_SVC)]
    base = {}
    for s in svcs:
        slo = rng.choice((0.999, 0.995))
        base[s] = {"req": int(rng.lognormvariate(12.5, 0.6)), "slo": slo,
                   "err": (1 - slo) * rng.uniform(0.08, 0.3), "p99": rng.uniform(80, 400),
                   "mem": rng.uniform(500, 4000), "size": rng.choice((100, 200, 500)),
                   "free0": rng.uniform(0.55, 0.7), "cert": rng.randint(20, 90)}
    rotation = set(rng.sample(svcs, 8))       # weekly log rotation (disk sawtooth)
    batch = set(rng.sample(svcs, 5))          # weekly batch restarts
    twins = {}

    def tag(s, d, t):
        twins.setdefault((s, d), []).append(t)

    # incidents: distinct services, scored days 33-48 (room for multi-day shapes)
    types = [t for t in CORROBORATED + SINGLE for _ in range(2)]
    inc_svcs = rng.sample([s for s in svcs if s not in rotation], len(types))
    labels = []
    plan = {}
    for t, s in zip(types, inc_svcs):
        d0 = rng.randint(33, 46)
        plan[s] = (t, d0)
    deploy = {(s, d): rng.random() < 0.15 for s in svcs for d in range(N_DAYS)}
    peaks = {(s, rng.randint(35, 55)) for s in rng.sample([x for x in svcs if x not in plan], 2)}
    rows = []
    cert = {s: base[s]["cert"] for s in svcs}
    free = {s: base[s]["free0"] * base[s]["size"] for s in svcs}
    for d in range(N_DAYS):
        weekday = d % 7 < 5
        for s in svcs:
            b = base[s]
            wf = 1.0 if weekday else 0.6
            req = b["req"] * wf * rng.uniform(0.9, 1.1)
            err_ratio = b["err"] * rng.uniform(0.8, 1.2)
            p99 = b["p99"] * rng.uniform(0.92, 1.08)
            mem = b["mem"] * rng.uniform(0.97, 1.03)
            restarts = 0
            crash = 0          # P2c: restarts whose termination reason is a failure (no rng use)
            oom = 0
            dep = deploy[(s, d)]
            if dep:
                restarts += 3
                tag(s, d, "routine_deploy")
            if deploy.get((s, d - 1)):
                mem *= 1.08
                tag(s, d, "cache_warmup")
            if deploy.get((s, d - 2)):
                mem *= 1.04
            if s in batch and d % 7 == 6:
                restarts += rng.randint(1, 3)
                tag(s, d, "batch_restart")
            if (s, d) in peaks:
                req *= 3
                p99 *= 1.15
                tag(s, d, "planned_peak")
            # disk
            if s in rotation:
                if d % 7 == 6:
                    free[s] = b["free0"] * b["size"]
                    tag(s, d, "log_rotation")
                else:
                    free[s] -= b["size"] * rng.uniform(0.005, 0.015)
            else:
                free[s] = b["free0"] * b["size"] * rng.uniform(0.99, 1.01)
            # certificates: renew at <= 10 days left (twin), else count down
            cert[s] -= 1
            if cert[s] <= 10 and not (s in plan and plan[s][0] == "cert_expiry"):
                cert[s] = 90
                tag(s, d, "cert_renewal")
            # incidents
            if s in plan:
                t, d0 = plan[s]
                k = d - d0
                if t == "memory_leak" and 0 <= k <= 6:
                    mem = b["mem"] * 1.06 ** (k + 1)
                    if k == 6:
                        oom, restarts = 2, restarts + 2
                        crash += 2
                elif t == "slow_burn" and 0 <= k <= 2:
                    err_ratio = (1 - b["slo"]) * rng.uniform(3, 6)
                elif t == "deploy_regression" and 0 <= k <= 1:
                    if k == 0:
                        dep = True
                    err_ratio *= 5
                    p99 *= 1.6
                elif t == "disk_fill" and 0 <= k <= 5:
                    start = b["free0"] * b["size"]
                    free[s] = start - (start - 0.03 * b["size"]) * (k + 1) / 6
                elif t == "crash_loop" and 0 <= k <= 1:
                    n_crash = rng.randint(40, 80)
                    restarts += n_crash
                    crash += n_crash
                    err_ratio *= 4
                elif t == "cert_expiry" and k == 0:
                    cert[s] = 9
                elif t == "latency_creep" and 0 <= k <= 11:
                    p99 = b["p99"] * 1.04 ** (k + 1) * rng.uniform(0.98, 1.02)
            rows.append({"service": s, "day": d, "requests": int(req), "errors": int(req * err_ratio),
                         "p99_ms": round(p99, 3), "mem_max_mb": round(mem, 3), "mem_limit_mb": round(b["mem"] * 2, 3),
                         "restarts": restarts, "crash_restarts": crash, "oom_kills": oom, "disk_free_gb": round(max(0.0, free[s]), 4),
                         "disk_size_gb": b["size"], "cert_days_left": cert[s], "deploys": int(dep), "slo": b["slo"]})
    span = {"memory_leak": (3, 7), "slow_burn": (0, 3), "deploy_regression": (0, 2), "disk_fill": (1, 6),
            "crash_loop": (0, 2), "cert_expiry": (2, 9), "latency_creep": (3, 12)}
    for s, (t, d0) in sorted(plan.items()):
        a, z = span[t]
        labels.append({"service": s, "type": t, "start": d0 + a, "end": d0 + z})
    return rows, labels, twins

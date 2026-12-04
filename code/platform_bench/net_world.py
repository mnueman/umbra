"""PREREG-PLATFORM-P6 benchmark: network health world.

60 days (train 0-29, scored 30-59), 6 sites, 24 devices with roles
(core, edge, firewall, resolver, access). One row per device per day, the
fields the network pack reads (absent where a role has no such signal):
  util_p95, err_ratio, discard_ratio, flaps, bgp_drops, conntrack_frac,
  latency_ms, dns_queries, dns_servfail, config_changes.
maintenance: {(device, day)} from the change calendar (context feed, like
the security change-ticket registry): a ticketed change and its expected
flap are explained; errors that persist are not.
"""
from __future__ import annotations

import random

N_DAYS, TRAIN_DAYS = 60, 30
ROLES = ("core", "core", "edge", "firewall", "resolver", "access")   # x 4 per... 6 sites x 4 devices = 24
INCIDENTS = ("failing_optic", "bgp_instability", "dns_outage", "link_congestion", "conntrack_exhaustion",
             "bad_config_push")
NEEDS_ROLE = {"failing_optic": ("core", "access"), "bgp_instability": ("edge",), "dns_outage": ("resolver",),
              "link_congestion": ("core", "access"), "conntrack_exhaustion": ("firewall",),
              "bad_config_push": ("core", "edge", "access", "firewall")}


def generate(seed: int) -> dict:
    rng = random.Random(seed)
    devices = []
    for s in range(6):
        roles = rng.sample(["core", "edge", "firewall", "resolver", "access", "access"], 4)
        if s == 0:
            roles = ["core", "edge", "firewall", "resolver"]
        for j, role in enumerate(roles):
            devices.append({"name": f"site{s}-{role}{j}", "site": f"site{s}", "role": role,
                            "util": rng.uniform(0.25, 0.6), "err": rng.uniform(1e-6, 2e-5),
                            "lat": rng.uniform(8, 40), "ct": rng.uniform(0.2, 0.45),
                            "dnsq": rng.randint(200_000, 900_000), "backup": rng.random() < 0.25})
    rows, labels, twins, maint = [], [], [], set()
    plan = {}
    pool = list(devices)
    rng.shuffle(pool)
    for k, kind in enumerate(INCIDENTS * 2):
        cand = [d for d in pool if d["role"] in NEEDS_ROLE[kind] and d["name"] not in plan]
        if cand:
            d = cand[0]
            plan[d["name"]] = (kind, rng.randint(TRAIN_DAYS + 1, N_DAYS - 4))
    for day in range(N_DAYS):
        weekend = day % 7 in (5, 6)
        for d in devices:
            r = {"device": d["name"], "site": d["site"], "role": d["role"], "day": day}
            wf = 0.55 if weekend else 1.0
            if d["role"] in ("core", "access", "edge"):
                r["util_p95"] = round(min(0.99, d["util"] * wf * rng.uniform(0.85, 1.15)), 4)
                r["err_ratio"] = d["err"] * rng.uniform(0.5, 1.5)
                r["discard_ratio"] = d["err"] * rng.uniform(0.2, 1.0)
                r["flaps"] = 1 if rng.random() < 0.02 else 0
                if r["flaps"]:
                    twins.append((d["name"], day, "single_flap"))
                if d["backup"] and day % 7 == 5:               # twin: weekly backup fills the link at night
                    r["util_p95"] = round(rng.uniform(0.9, 0.97), 4)
                    twins.append((d["name"], day, "weekly_backup"))
            if d["role"] == "edge":
                r["bgp_drops"] = 0
                r["latency_ms"] = round(d["lat"] * rng.uniform(0.9, 1.1), 3)
            if d["role"] == "firewall":
                r["conntrack_frac"] = round(d["ct"] * wf * rng.uniform(0.85, 1.15), 4)
                r["err_ratio"] = d["err"] * rng.uniform(0.5, 1.5)
            if d["role"] == "resolver":
                q = int(d["dnsq"] * wf * rng.uniform(0.9, 1.1))
                r["dns_queries"] = q
                r["dns_servfail"] = int(q * rng.uniform(0.0005, 0.0015))
                r["latency_ms"] = round(rng.uniform(2, 6), 3)
            r["config_changes"] = 1 if rng.random() < 0.04 else 0
            if r["config_changes"]:
                twins.append((d["name"], day, "routine_config_change"))
            if rng.random() < 0.015 and "flaps" in r:          # twin: planned maintenance, ticketed
                r["config_changes"] += 1
                r["flaps"] += 1
                maint.add((d["name"], day))
                twins.append((d["name"], day, "planned_maintenance"))
            kind, d0 = plan.get(d["name"], (None, -99))
            k = day - d0
            if kind == "failing_optic" and 0 <= k <= 2:
                r["err_ratio"] = d["err"] * rng.uniform(40, 120) * (k + 1)
                r["flaps"] = r.get("flaps", 0) + rng.randint(2, 6)
            elif kind == "bgp_instability" and 0 <= k <= 1:
                r["bgp_drops"] = rng.randint(3, 9)
                r["latency_ms"] = round(d["lat"] * rng.uniform(2.5, 4), 3)
            elif kind == "dns_outage" and k == 0:
                r["dns_servfail"] = int(r["dns_queries"] * rng.uniform(0.08, 0.25))
                r["latency_ms"] = round(rng.uniform(40, 120), 3)
            elif kind == "link_congestion" and 0 <= k <= 2:
                r["util_p95"] = round(rng.uniform(0.97, 0.995), 4)
                r["discard_ratio"] = d["err"] * rng.uniform(80, 300)
            elif kind == "conntrack_exhaustion" and 0 <= k <= 1:
                r["conntrack_frac"] = round(rng.uniform(0.96, 1.0), 4)
                r["err_ratio"] = d["err"] * rng.uniform(50, 200)
            elif kind == "bad_config_push" and 0 <= k <= 1:
                if k == 0:
                    r["config_changes"] = r.get("config_changes", 0) + 1
                r["err_ratio"] = d["err"] * rng.uniform(30, 90)
                if "flaps" in r:
                    r["flaps"] = r.get("flaps", 0) + rng.randint(2, 4)
            rows.append(r)
    for name, (kind, d0) in sorted(plan.items()):
        span = {"failing_optic": 2, "bgp_instability": 1, "dns_outage": 0, "link_congestion": 2,
                "conntrack_exhaustion": 1, "bad_config_push": 1}[kind]
        labels.append({"device": name, "type": kind, "start": d0, "end": d0 + span})
    return {"rows": rows, "labels": labels, "twins": twins, "maintenance": sorted(maint)}

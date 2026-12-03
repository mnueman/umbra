"""Harness half of signals: synthetic world builders, twin tests and
measurement for the signals detection content. The detection content itself
(variants, frozen patterns, match functions) lives in umbra_core.signals and is
re-exported here so existing harness imports keep working."""
from umbra_core import signals as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})


def migration_check(bus: Bus, run: dict, records, cfg: Config = DEFAULT,
                    tol: float = 1e-9) -> dict:
    """The migration test (comms-spec 2.6, prereg D4): the bus fold must
    reproduce the v7 risk numbers exactly on every entity-day of the
    test window. Returns the comparison, with every divergence listed.
    """
    findings_by_key = run["findings_by_key"]
    gap_by_key = run.get("gap_by_key", {})
    users = sorted({r.user_id for r in records})
    by_user: dict[str, list] = defaultdict(list)
    for (u, _d), fl in findings_by_key.items():
        by_user[u].extend(fl)
    bus_by_user: dict[str, list] = defaultdict(list)
    for s in bus.signals:
        bus_by_user[s.entity].append(s)
    retracted = bus.retracted_seqs()
    divergences = []
    max_abs_diff = 0.0
    n = 0
    for user in users:
        for day in range(cfg.train_days, cfg.n_days):
            v7 = v7_risk(user, day, by_user.get(user, []), gap_by_key, cfg)
            bv = _fold_signals(bus_by_user.get(user, []), user, day, cfg,
                               retracted, {}, False)
            n += 1
            diff = abs(v7[0] - bv[0])
            max_abs_diff = max(max_abs_diff, diff)
            if diff > tol or v7[1] != bv[1] or v7[2] != bv[2] \
                    or v7[3] != bv[3]:
                divergences.append({
                    "user": user, "day": day,
                    "v7_risk": v7[0], "bus_risk": bv[0],
                    "v7_families": sorted(v7[1]),
                    "bus_families": sorted(bv[1]),
                    "v7_tactics": sorted(v7[2]),
                    "bus_tactics": sorted(bv[2]),
                    "v7_channels": sorted(v7[3]),
                    "bus_channels": sorted(bv[3])})
    return {"identical": not divergences, "entity_days_compared": n,
            "n_divergences": len(divergences),
            "max_abs_diff": max_abs_diff,
            "divergences": divergences[:20]}


# ---------------------------------------------------------------------------
# Audits + measurements (comms-spec section 3)
# ---------------------------------------------------------------------------

def double_count_audit(bus: Bus, run: dict, cfg: Config = DEFAULT) -> dict:
    """For every surfaced case: distinct finding ids cited by its
    corroborating signals, families spanned. Passes iff every case cites
    >= 2 distinct finding ids spanning >= 2 families, or surfaced via
    the gap exception (which waives corroboration by design, never the
    risk bar)."""
    sig_by_fid: dict[str, Signal] = {}
    for s in bus.signals:
        if s.kind == "CORROBORATE":
            for fid in s.finding_ids:
                sig_by_fid.setdefault(fid, s)
    rows = []
    failures = []
    for c in run["cases"]:
        fids = {finding_id(f) for f in c.window if f.pct >= cfg.min_pct}
        fams = {sig_by_fid[fid].family for fid in fids
                if fid in sig_by_fid}
        ok = (len(fids) >= 2 and len(fams) >= 2) or c.gap_exception
        row = {"user": c.user_id, "day": c.day,
               "distinct_finding_ids": len(fids),
               "families_spanned": len(fams),
               "families": sorted(fams),
               "gap_exception": c.gap_exception, "pass": ok}
        rows.append(row)
        if not ok:
            failures.append(row)
    return {"pass": not failures, "cases_checked": len(rows),
            "failures": failures,
            "min_distinct_finding_ids": min(
                (r["distinct_finding_ids"] for r in rows), default=0),
            "min_distinct_finding_ids_non_gap": min(
                (r["distinct_finding_ids"] for r in rows
                 if not r["gap_exception"]), default=0),
            "gap_exception_cases": sum(1 for r in rows
                                       if r["gap_exception"])}


def watch_hit_rate(bus: Bus, run: dict, cfg: Config = DEFAULT) -> dict:
    """WATCHes that produced a CORROBORATE inside the window vs expired.
    A hit is a leg-2 finding (Lateral Movement / Privilege Escalation,
    pct >= channel_min_pct, corroborating channel) on the same entity
    strictly after the watch day and within ttl days. Diagnostic in v8.
    """
    findings_by_key = run["findings_by_key"]
    watches = [s for s in bus.signals if s.kind == "WATCH"]
    hits = expired = 0
    hit_keys = []
    for w in watches:
        hit = False
        for d in range(w.day + 1, w.day + BUS_TTL_DAYS["WATCH"] + 1):
            for f in findings_by_key.get((w.entity, d), []):
                if f.tactic in LEG2_TACTICS \
                        and f.pct >= cfg.channel_min_pct \
                        and f.channel not in NON_CORROBORATING:
                    hit = True
        if hit:
            hits += 1
            hit_keys.append(w.key())
        else:
            expired += 1
    return {"watches": len(watches), "hits": hits, "expired": expired,
            "hit_rate": round(hits / len(watches), 3) if watches else None,
            "hit_keys": hit_keys[:10]}


def handoff_latency(bus: Bus, run: dict, cfg: Config = DEFAULT) -> dict:
    """Days from first CORROBORATE to case surfacing, and from case to
    SOAR GATE_DECISION. Median + max over surfaced cases."""
    def _median(xs):
        xs = sorted(xs)
        return xs[len(xs) // 2] if xs else None
    # Per case: earliest CORROBORATE day among its window findings.
    to_case = []
    to_gate = []
    gate_day: dict = {}
    for s in bus.signals:
        if s.kind == "GATE_DECISION":
            gate_day[(s.entity, s.day)] = s.day
    for c in run["cases"]:
        fids = [finding_id(f) for f in c.window if f.pct >= cfg.min_pct]
        days = [s.day for s in bus.signals
                if s.kind == "CORROBORATE"
                and set(s.finding_ids) & set(fids)]
        if days:
            to_case.append(c.day - min(days))
        if (c.user_id, c.day) in gate_day:
            to_gate.append(gate_day[(c.user_id, c.day)] - c.day)
    return {"cases": len(run["cases"]),
            "first_corrob_to_case_median": _median(to_case),
            "first_corrob_to_case_max": max(to_case) if to_case else None,
            "case_to_gate_median": _median(to_gate),
            "case_to_gate_max": max(to_gate) if to_gate else None,
            "cases_without_gate": len(run["cases"]) - len(to_gate)}


def retract_audit(bus: Bus, run: dict, records, cfg: Config = DEFAULT) -> dict:
    """RETRACTs issued, INVALID retractions, known-bad finding ids ever
    retracted (must be 0). The false-benign rule: no RETRACT ever cites
    a known-bad finding id."""
    bad_keys = {(r.user_id, r.day) for r in records if r.known_bad}
    retracts = [s for s in bus.signals if s.kind == "RETRACT"]
    invalid = [s for s in retracts if s.status != "valid"]
    known_bad_retracted = []
    for s in retracts:
        if s.status != "valid":
            continue
        for fid in s.finding_ids:
            parts = fid.split(":")
            if len(parts) >= 2 and (parts[0], int(parts[1])) in bad_keys:
                known_bad_retracted.append(fid)
    return {"issued": len(retracts), "invalid": len(invalid),
            "invalid_keys": [s.key() for s in invalid],
            "known_bad_retracted": len(known_bad_retracted),
            "known_bad_retracted_ids": sorted(set(known_bad_retracted))}


def flood_audit(bus: Bus, cfg: Config = DEFAULT) -> dict:
    """Signals damped by the sender rate limit (2.5). Recorded, never
    silently applied: the shipped fold runs with apply_damping=False.
    """
    return {"flooded_groups": len(bus.flood),
            "excess_signals": sum(v["excess"] for v in bus.flood.values()),
            "groups": [{"agent": k[0], "entity": k[1], "day": k[2],
                        "count": v["count"],
                        "damped_weight": round(v["damped_weight"], 4)}
                       for k, v in sorted(bus.flood.items())]}


def bus_measurements(bus: Bus, run: dict, records,
                     cfg: Config = DEFAULT) -> dict:
    """All comms-spec section 3 measurements for one world."""
    from collections import Counter
    by_kind = dict(sorted(Counter(s.kind for s in bus.signals).items()))
    mig = migration_check(bus, run, records, cfg)
    return {
        "bus_signals_total": len(bus.signals),
        "bus_signals_by_kind": by_kind,
        "bus_double_count_audit": double_count_audit(bus, run, cfg),
        "bus_handoff_latency": handoff_latency(bus, run, cfg),
        "bus_watch_hit_rate": watch_hit_rate(bus, run, cfg),
        "bus_retract_audit": retract_audit(bus, run, records, cfg),
        "bus_flood_damping": flood_audit(bus, cfg),
        "bus_risk_replay": mig,
        "bus_threads": len(bus.threads),
        "bus_ledger_records": len(bus.ledger.records),
        "bus_hash": bus.hash(),
    }


def build_bus(run: dict, records, cfg=_core.DEFAULT, retract_specs=None,
              degraded_days=None):
    """Harness build_bus: the synthetic world's collector outage day is
    the known-degraded day unless the caller says otherwise."""
    if degraded_days is None:
        from .generate import COLLECTOR_OUTAGE_DAY
        degraded_days = frozenset({COLLECTOR_OUTAGE_DAY})
    return _core.build_bus(run, records, cfg, retract_specs=retract_specs,
                           degraded_days=degraded_days)

"""P-MULTIDAY (Day 5 AM, prereg-v13, research D11): cumulative-volume
multi-day aggregation layer.

A pure function over the ordered DayRecord stream. It emits multi-day
findings, consumed by detectors.py as three new detectors
(multiday_exfil, multiday_scan, multiday_clone). No UI work.

Design (D11), verbatim from the research note:
- Windows frozen in config: slow exfil W=5 days, slow scan W=7 days,
  slow clone W=5 days. A rolling window ending on the scored day.
  Windows are built from the ordered TEST records only: the layer
  reads frozen train baselines plus the test stream, so a window never
  straddles the train/test boundary and the first W-day window ends on
  the W-th test day (the twin shapes start on the first test day, so
  the exfil/clone twins fire on test day 5 and the scan twin on test
  day 7).
- Bars are RAW-VOLUME bars against frozen per-key train-window
  baselines, NOT standardised z-scores. The Day 4 PM CUSUM failure
  rules z-scores out on measured grounds: the benign seasonal z is
  right-skewed (mean +0.45, p99 +8.5 to +10.7) and drifts +0.10/day,
  so any z-based cumulative score fires on benign days (benign
  quarantine rate 8.51 to 18.66 percent vs the 1 percent cap, onset
  coverage 0/6 at every pair; see validation-v11/RESULTS.md P-CUSUM).
- Slow exfil fires when the 5-day cumulative egress to ONE rare
  destination (fleet sources at most 2) reaches
  max(200 MB, multiplier times the entity train-window 5-day cumulative
  p95 for that destination) AND active days are at least 3 of 5.
- Slow scan fires when the 7-day cumulative distinct ports/hosts
  reaches max(50 ports, multiplier times the train 7-day cumulative
  p95) with active days at least 4 of 7.
- Slow clone fires when the 5-day cumulative file reads / repo ops
  from one repository reaches max(25 ops, multiplier times the train
  5-day cumulative p95) with active days at least 3 of 5.
- Fired-window registry with the ancestry rule against the daily
  finding (no double-counting): once a multi-day finding fires for an
  (entity, key) pair, the pair is suppressed for re-fire until the
  window has fully slid past the firing day. The multi-day finding
  shares its root evidence field with the daily volume finding, so it
  cannot be a second channel; risk is added once, on the firing day.
- A multi-day finding is one family and still needs a second family
  (or a RULE family) to open a case under the existing surfacing rule.
- Determinism: only frozen baselines (train window) and the ordered
  test records are read. No wall-clock, no randomness, no LLM call.
  Replay reproduces the same findings byte for byte.

Field proxies (DayRecord carries no per-destination egress breakdown,
no distinct-ports field, and no repository field; the proxies are
stated here, not hidden):
- Exfil key is (entity, egress_dest); the daily value is egress_mb on
  days the record's egress_dest equals the key. The baseline is the
  p95 of the entity's train-window rolling 5-day cumulative egress to
  THAT destination. A destination never seen in the train window has
  a zero baseline, so the 200 MB floor binds: a slow exfil to a new
  rare destination is judged against the floor, not against the
  entity's total egress (which would make the twin unmeasurable).
- Scan has two legs. (a) Per-host leg: key (entity, dest_host), daily
  value discovery_queries on days the record's dest_host equals the
  key, read as ports probed against that host that day. (b)
  Horizontal leg: key (entity, HOSTS), daily value distinct_hosts,
  read as distinct hosts touched that day. Either leg can fire; both
  use the same bar and active-days test. The baseline for each leg is
  the p95 of the train-window rolling 7-day cumulative for that key.
- Clone key is (entity, process); the daily value is file_reads on
  days the record's process equals the key, read as repo operations
  performed by that tool that day. The baseline is the p95 of the
  train-window rolling 5-day cumulative file_reads for that process.
  A tool never run in the train window has a zero baseline, so the
  25-op floor binds.
- Scanner gate: a scan window containing any day with change_ticket
  True does not fire (a scheduled, ticketed scanner is the benign
  twin; the ticket is the same pattern the P-COV rules use). Exfil
  has no ticket gate: the backup twin must be excluded by the rarity
  test alone, or the falsifier (backup fires at every multiplier)
  would be masked.
- Active day: a window day whose keyed daily value is greater than 0.
  A missing day contributes 0; a gap longer than 3 days resets the
  window (state before the gap is dropped).
"""

from __future__ import annotations

import numpy as np

from .config import DEFAULT, Config
from .generate import DayRecord

# Detector ids, shared with detectors.py.
EXFIL_DETECTOR = "multiday_exfil"
SCAN_DETECTOR = "multiday_scan"
CLONE_DETECTOR = "multiday_clone"
MULTIDAY_DETECTORS = (EXFIL_DETECTOR, SCAN_DETECTOR, CLONE_DETECTOR)

# Scan horizontal leg key (entity-level distinct-hosts cumulative).
HOSTS_KEY = "__hosts__"


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    return float(np.percentile(np.asarray(values, dtype=float), 95))


def _rolling_sums(daily: dict[int, float], window: int,
                  days: list[int]) -> list[float]:
    """Rolling `window`-day sums over the given ordered days. A day not
    in `daily` contributes 0. Only windows fully inside `days` count."""
    out = []
    for i in range(window - 1, len(days)):
        out.append(sum(daily.get(d, 0.0) for d in days[i - window + 1:i + 1]))
    return out


def _train_baseline(records: list[DayRecord], user: str, key: str,
                    value_fn, window: int, cfg: Config) -> float:
    """p95 of the rolling `window`-day cumulative sums for (user, key)
    over the train window. A key never seen in the train window has a
    zero baseline (every rolling sum is 0)."""
    train_days = sorted({r.day for r in records
                         if r.user_id == user
                         and cfg.train_start <= r.day < cfg.train_days})
    daily: dict[int, float] = {}
    for r in records:
        if r.user_id != user:
            continue
        if not (cfg.train_start <= r.day < cfg.train_days):
            continue
        v = value_fn(r, key)
        if v:
            daily[r.day] = daily.get(r.day, 0.0) + v
    return _p95(_rolling_sums(daily, window, train_days))


def _exfil_value(rec: DayRecord, key: str) -> float:
    return rec.egress_mb if rec.egress_dest == key else 0.0


def _scan_value(rec: DayRecord, key: str) -> float:
    if key == HOSTS_KEY:
        return float(rec.distinct_hosts)
    return float(rec.discovery_queries) if rec.dest_host == key else 0.0


def _clone_value(rec: DayRecord, key: str) -> float:
    return float(rec.file_reads) if rec.process == key else 0.0


def compute_multiday(records: list[DayRecord],
                     cfg: Config = DEFAULT) -> list[dict]:
    """Pure function over the ordered DayRecord stream. Returns a list
    of finding dicts, sorted by (day, user_id, detector_id, key), each
    with: detector_id, user_id, day, key, cumulative, bar, active_days,
    window, multiplier, baseline_p95, fleet_srcs (exfil only),
    ticketed (scan only). Findings are emitted only for test days
    (day >= cfg.train_days). The fired-window registry suppresses a
    re-fire for an (entity, key) pair until the window has fully slid
    past the firing day (next eligible firing day >= firing day + W)."""
    by_user: dict[str, list[DayRecord]] = {}
    for r in records:
        by_user.setdefault(r.user_id, []).append(r)
    for rs in by_user.values():
        rs.sort(key=lambda r: r.day)

    # Fleet sources per (destination, day): distinct entities whose
    # egress_dest equals the destination that day. The window rarity
    # count is the union over the window days.
    dest_days: dict[str, dict[int, set]] = {}
    for r in records:
        if r.egress_dest:
            dest_days.setdefault(r.egress_dest, {}).setdefault(
                r.day, set()).add(r.user_id)

    findings: list[dict] = []
    last_fire: dict[tuple, int] = {}

    def _suppressed(kind: str, user: str, key: str, day: int,
                    window: int) -> bool:
        lf = last_fire.get((kind, user, key))
        return lf is not None and day < lf + window

    def _note(kind: str, user: str, key: str, day: int):
        last_fire[(kind, user, key)] = day

    for user, rs in sorted(by_user.items()):
        # Windows are built from the ordered TEST records only (the
        # layer reads frozen train baselines plus the test stream; a
        # window never straddles the train/test boundary, so the first
        # W-day window ends on the W-th test day). Baselines still read
        # the train records.
        test_rs = [r for r in rs if r.day >= cfg.train_days]
        days = [r.day for r in test_rs]
        by_day = {r.day: r for r in test_rs}
        # Gap reset: a gap longer than 3 days drops all state before it.
        # Records here are contiguous in practice; the rule is enforced
        # by splitting the day list at gaps of 4+ missing days and never
        # letting a window cross a split.
        segments: list[list[int]] = []
        cur: list[int] = []
        for d in days:
            if cur and d - cur[-1] > 4:
                segments.append(cur)
                cur = []
            cur.append(d)
        if cur:
            segments.append(cur)

        # --- exfil: keys are the egress destinations this entity used.
        exfil_keys = sorted({r.egress_dest for r in test_rs if r.egress_dest})
        for key in exfil_keys:
            w = cfg.multiday_exfil_window
            base = _train_baseline(rs, user, key, _exfil_value, w, cfg)
            bar = max(cfg.multiday_exfil_floor_mb,
                      cfg.multiday_exfil_mult * base)
            for seg in segments:
                daily = {d: _exfil_value(by_day[d], key)
                         for d in seg if d in by_day}
                for i in range(w - 1, len(seg)):
                    day = seg[i]
                    if day < cfg.train_days:
                        continue
                    window_days = seg[i - w + 1:i + 1]
                    total = sum(daily.get(d, 0.0) for d in window_days)
                    active = sum(1 for d in window_days
                                 if daily.get(d, 0.0) > 0)
                    if total < bar or active < cfg.multiday_exfil_min_active:
                        continue
                    if _suppressed("exfil", user, key, day, w):
                        continue
                    fleet = set()
                    for d in window_days:
                        fleet |= dest_days.get(key, {}).get(d, set())
                    if len(fleet) > cfg.multiday_max_fleet_srcs:
                        continue
                    _note("exfil", user, key, day)
                    findings.append({
                        "detector_id": EXFIL_DETECTOR, "user_id": user,
                        "day": day, "key": key, "cumulative": total,
                        "bar": bar, "active_days": active, "window": w,
                        "multiplier": cfg.multiday_exfil_mult,
                        "baseline_p95": base,
                        "fleet_srcs": len(fleet), "ticketed": False,
                    })

        # --- scan: per-host keys plus the horizontal hosts leg.
        scan_keys = sorted({r.dest_host for r in test_rs if r.dest_host})
        scan_keys.append(HOSTS_KEY)
        for key in scan_keys:
            w = cfg.multiday_scan_window
            base = _train_baseline(rs, user, key, _scan_value, w, cfg)
            bar = max(cfg.multiday_scan_floor_ports,
                      cfg.multiday_scan_mult * base)
            for seg in segments:
                daily = {d: _scan_value(by_day[d], key)
                         for d in seg if d in by_day}
                for i in range(w - 1, len(seg)):
                    day = seg[i]
                    if day < cfg.train_days:
                        continue
                    window_days = seg[i - w + 1:i + 1]
                    total = sum(daily.get(d, 0.0) for d in window_days)
                    active = sum(1 for d in window_days
                                 if daily.get(d, 0.0) > 0)
                    if total < bar or active < cfg.multiday_scan_min_active:
                        continue
                    if _suppressed("scan", user, key, day, w):
                        continue
                    ticketed = any(by_day[d].change_ticket
                                   for d in window_days if d in by_day)
                    if ticketed:
                        continue
                    _note("scan", user, key, day)
                    findings.append({
                        "detector_id": SCAN_DETECTOR, "user_id": user,
                        "day": day, "key": key, "cumulative": total,
                        "bar": bar, "active_days": active, "window": w,
                        "multiplier": cfg.multiday_scan_mult,
                        "baseline_p95": base,
                        "fleet_srcs": None, "ticketed": ticketed,
                    })

        # --- clone: keys are the processes this entity ran.
        clone_keys = sorted({r.process for r in test_rs if r.process})
        for key in clone_keys:
            w = cfg.multiday_clone_window
            base = _train_baseline(rs, user, key, _clone_value, w, cfg)
            bar = max(cfg.multiday_clone_floor_ops,
                      cfg.multiday_clone_mult * base)
            for seg in segments:
                daily = {d: _clone_value(by_day[d], key)
                         for d in seg if d in by_day}
                for i in range(w - 1, len(seg)):
                    day = seg[i]
                    if day < cfg.train_days:
                        continue
                    window_days = seg[i - w + 1:i + 1]
                    total = sum(daily.get(d, 0.0) for d in window_days)
                    active = sum(1 for d in window_days
                                 if daily.get(d, 0.0) > 0)
                    if total < bar or active < cfg.multiday_clone_min_active:
                        continue
                    if _suppressed("clone", user, key, day, w):
                        continue
                    _note("clone", user, key, day)
                    findings.append({
                        "detector_id": CLONE_DETECTOR, "user_id": user,
                        "day": day, "key": key, "cumulative": total,
                        "bar": bar, "active_days": active, "window": w,
                        "multiplier": cfg.multiday_clone_mult,
                        "baseline_p95": base,
                        "fleet_srcs": None, "ticketed": False,
                    })

    findings.sort(key=lambda f: (f["day"], f["user_id"],
                                 f["detector_id"], str(f["key"])))
    return findings

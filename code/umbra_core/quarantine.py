"""Quarantine sets + retrain-gate statistics (research §B.2-B.6).

A quarantine set is a NAMED, VERSIONED, AUDITABLE set of (entity, day)
pairs excluded from training, with a reason code per entry. Four sources
feed it, in priority order (research §B.3):

  1. confirmed_bad: any entity-day with a confirmed true-positive case,
     plus a contamination window (default +/-7 days; the attacker's ramp
     precedes the detected act);
  2. open_case: entities with open cases (champion-run cases in the
     retrain window's recent past), whole open window (case day +/-7d);
  3. ramp_suspect: entities with long-vs-short disagreement > +2
     sustained >= 3 days (research §B.2), or a Mann-Kendall + Sen's
     slope canary firing over the window (research §B.4). A canary-flagged
     entity has ALL its window days quarantined: if it ramped all
     window, none of its window days are clean training data. A
     disagreement that resolves on its own is NOT clearance (a completed
     ramp also resolves disagreement) - entries expire only by reason.
  4. drift_day: days where a drift detector fired fleet-wide are
     quarantined for ALL entities until classified.

Quarantine is append-only with expiry by reason only. The retrain job
refuses to run if the quarantine set cannot be loaded (fail closed).
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path

from .config import (DEFAULT, QUARANTINE_CONTAMINATION_DAYS,
                     RAMP_DISAGREEMENT_MIN, RAMP_SUSTAIN_DAYS, Config)
from .features import (drift_canary, long_short_disagreement,
                       short_window_z, weekday_series)
from .records import DayRecord

QUARANTINE_VERSION = "quarantine-v3.0.0"

REASON_CONFIRMED = "confirmed_bad"
REASON_CONTAMINATION = "contamination"
REASON_OPEN_CASE = "open_case"
REASON_RAMP = "ramp_suspect"
REASON_CANARY = "ramp_suspect_canary"
REASON_DRIFT_DAY = "drift_day"
# v8 P4(a): a champion near-miss day (2 channels, one short of a case)
# is suspect for training purposes even though it never surfaced.
REASON_NEAR_MISS = "near_miss_suspect"
# v8 P4(a): same shape one bar lower, for 2-channel days the frozen
# near-miss predicate misses on risk alone (u050:37 scores 32.45
# against the 35.0 surface bar). The bar is t_critical, an existing
# frozen constant, not a new magic number.
REASON_SUB_BAR = "sub_bar_suspect"
REASON_RAMP_CLOSURE = "ramp_closure"  # v10 PREREG R5


@dataclass
class Quarantine:
    version: str = QUARANTINE_VERSION
    built_from: dict = field(default_factory=dict)
    # (user, day) -> sorted reason codes
    entries: dict = field(default_factory=dict)
    ramp_suspect_entities: dict = field(default_factory=dict)  # user -> [features]
    drift_days: list = field(default_factory=list)

    def add(self, user: str, day: int, reason: str):
        self.entries.setdefault((user, day), set()).add(reason)

    def __contains__(self, key) -> bool:
        return key in self.entries

    def keys(self):
        return set(self.entries)

    def reason_codes(self, user: str, day: int) -> list:
        return sorted(self.entries.get((user, day), set()))

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "built_from": self.built_from,
            "entries": [{"user": u, "day": d, "reasons": sorted(rs)}
                        for (u, d), rs in sorted(self.entries.items())],
            "ramp_suspect_entities": {u: sorted(fs)
                                      for u, fs in sorted(self.ramp_suspect_entities.items())},
            "drift_days": sorted(self.drift_days),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Quarantine":
        q = cls(version=d["version"], built_from=d.get("built_from", {}),
                drift_days=list(d.get("drift_days", [])))
        for e in d["entries"]:
            q.entries[(e["user"], e["day"])] = set(e["reasons"])
        q.ramp_suspect_entities = {u: list(fs)
                                   for u, fs in d.get("ramp_suspect_entities", {}).items()}
        return q

    def save(self, path: Path):
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True))

    @classmethod
    def load(cls, path: Path) -> "Quarantine":
        """Fail closed: a missing or unreadable quarantine set raises,
        it never silently defaults to empty."""
        return cls.from_dict(json.loads(Path(path).read_text()))


def _disagreement_series(records_by_user_day, user: str, feature: str,
                         days: list[int], baselines) -> list:
    """Per-day disagreement (long_z - short_z) for one (entity, feature)
    over `days`. baselines supplies long_z; the short window reads the
    entity's own history. Returns [(day, disagreement)]."""
    hist = records_by_user_day.get(user, {})
    out = []
    for d in days:
        rec = hist.get(d)
        if rec is None:
            continue
        long_z = baselines.seasonal_z(rec, feature) if baselines is not None else None
        if long_z is None and baselines is not None:
            long_z = baselines.peer_z(rec, feature)
        out.append((d, long_short_disagreement(
            long_z, short_window_z(hist, d, feature))))
    return out


def build_quarantine(records: list[DayRecord], cfg: Config = DEFAULT,
                     train_start: int = 0, train_days: int = 30,
                     champion_cases=None, baselines=None,
                     champion_run=None,
                     confirmed_bad: frozenset = frozenset()) -> Quarantine:
    """Build the quarantine set for the training window
    [train_start, train_days). champion_cases are the champion run's
    cases (open cases at retrain time); baselines are the champion
    baselines (long_z reference for the disagreement series). Either may
    be None: the corresponding source contributes nothing, which is
    recorded in built_from so a thin quarantine is visible, not silent.
    champion_run (v8 P4(a)) is the champion score_all result dict: its
    near-miss ledger rows and its findings feed the suspect-day source
    (source 5). It uses only champion-run outputs, never labels.
    """
    from .config import TREND_FEATURES
    q = Quarantine()
    lo, hi = train_start, train_days
    window_days = list(range(lo, hi))
    by_user_day: dict = {}
    for r in records:
        by_user_day.setdefault(r.user_id, {})[r.day] = r
    sources = []
    # 1. confirmed-bad + contamination window.
    n_confirmed = 0
    for r in records:
        if (r.user_id, r.day) in confirmed_bad and lo <= r.day < hi:
            n_confirmed += 1
            q.add(r.user_id, r.day, REASON_CONFIRMED)
            for d in range(r.day - QUARANTINE_CONTAMINATION_DAYS,
                           r.day + QUARANTINE_CONTAMINATION_DAYS + 1):
                if lo <= d < hi and d != r.day:
                    q.add(r.user_id, d, REASON_CONTAMINATION)
    sources.append(f"confirmed_bad:{n_confirmed}")
    # 2. open cases (champion run): whole open window, case day +/-7d.
    n_open = 0
    if champion_cases:
        for c in champion_cases:
            n_open += 1
            for d in range(c.day - QUARANTINE_CONTAMINATION_DAYS,
                           c.day + QUARANTINE_CONTAMINATION_DAYS + 1):
                if lo <= d < hi:
                    q.add(c.user_id, d, REASON_OPEN_CASE)
    sources.append(f"open_cases:{n_open}")
    # 3. ramp-suspect: sustained disagreement + MK/Sen canary.
    n_ramp_days = n_canary_entities = 0
    for user in sorted(by_user_day):
        hist = by_user_day[user]
        for feat in TREND_FEATURES:
            series = _disagreement_series(by_user_day, user, feat,
                                          window_days, baselines)
            # sustained run of disagreement > +2 for >= 3 consecutive days
            run: list[int] = []
            for d, dis in series:
                if dis > RAMP_DISAGREEMENT_MIN:
                    run.append(d)
                else:
                    if len(run) >= RAMP_SUSTAIN_DAYS:
                        for rd in run:
                            q.add(user, rd, REASON_RAMP)
                            n_ramp_days += 1
                        q.ramp_suspect_entities.setdefault(user, set()).add(feat)
                    run = []
            if len(run) >= RAMP_SUSTAIN_DAYS:
                for rd in run:
                    q.add(user, rd, REASON_RAMP)
                    n_ramp_days += 1
                q.ramp_suspect_entities.setdefault(user, set()).add(feat)
            # MK + Sen's slope canary on the window's weekday series.
            vals = weekday_series(hist, hi - 1, feat, hi - lo)
            can = drift_canary(vals)
            if can["mk_z"] > 3.0 and can["sen_slope"] > 0:
                n_canary_entities += 1
                q.ramp_suspect_entities.setdefault(user, set()).add(feat)
                for d in window_days:
                    if d in by_user_day[user]:
                        q.add(user, d, REASON_CANARY)
    q.ramp_suspect_entities = {u: sorted(fs)
                               for u, fs in sorted(q.ramp_suspect_entities.items())}
    sources.append(f"ramp_suspect_days:{n_ramp_days}")
    sources.append(f"canary_entities:{n_canary_entities}")
    # 4. fleet-wide drift days: > 50% of entities disagreeing > +2 that day.
    n_drift = 0
    for d in window_days:
        dis_count = total = 0
        for user in sorted(by_user_day):
            if d not in by_user_day[user]:
                continue
            total += 1
            for feat in TREND_FEATURES:
                series = dict(_disagreement_series(by_user_day, user, feat,
                                                   [d], baselines))
                if series.get(d, 0.0) > RAMP_DISAGREEMENT_MIN:
                    dis_count += 1
                    break
        if total and dis_count / total > 0.5:
            q.drift_days.append(d)
            for user in sorted(by_user_day):
                if d in by_user_day[user]:
                    q.add(user, d, REASON_DRIFT_DAY)
            n_drift += 1
    sources.append(f"drift_days:{n_drift}")
    # 5. suspect days from the champion run (v8 P4(a)). Diagnosis: 5 of
    # the 6 leaked attack days sit in the champion's near-miss ledger
    # (risk >= t_surface, exactly min_channels - 1 channels, >= 2
    # families) and the sixth (u050:37, risk 32.45) misses that
    # predicate on risk alone. Both are label-blind: they read only
    # champion-run outputs. Each suspect day quarantines itself plus
    # the +/-7 contamination window, like a confirmed-bad day.
    # Limitation, stated: the champion only scores its test window, so
    # suspect days exist only for days the champion scored (here
    # 30-39); contamination around a day-33 row still reaches back to
    # day 26. A suspect day is quarantined even when it is benign: for
    # training hygiene a 2-channel day at the critical bar is suspect
    # whether or not it is an attack, and the cost (225 benign days on
    # this world) is measured in the gate, not assumed away.
    n_near = n_sub = 0
    if champion_run is not None:
        for row in champion_run.get("near_miss_ledger", []):
            d = row["day"]
            if lo <= d < hi:
                n_near += 1
                for dd in range(d - QUARANTINE_CONTAMINATION_DAYS,
                                d + QUARANTINE_CONTAMINATION_DAYS + 1):
                    if lo <= dd < hi:
                        q.add(row["user_id"], dd, REASON_NEAR_MISS)
        # Sub-bar scan: recompute the detector-only risk fold from the
        # champion findings for each scored day in the window. Days
        # already ledger rows are skipped (same reason, no double count
        # in the source tally). Gap points are not added here: the
        # ledger source already covers gap-boosted days, and this scan
        # is the detector-only complement.
        from .risk import entity_risk
        fbk = champion_run.get("findings_by_key", {})
        ledger_days = {(r["user_id"], r["day"])
                       for r in champion_run.get("near_miss_ledger", [])}
        by_user: dict = {}
        for (_u, _d), fl in fbk.items():
            by_user.setdefault(_u, []).extend(fl)
        for (u, d) in sorted(fbk):
            if not (lo <= d < hi) or (u, d) in ledger_days:
                continue
            window = [f for f in by_user.get(u, []) if d - 1 <= f.day <= d]
            score, families, _t, channels = entity_risk(window, d, cfg)
            if (cfg.t_critical <= score < cfg.t_surface
                    and len(channels) == cfg.min_channels - 1
                    and len(families) >= 2):
                n_sub += 1
                for dd in range(d - QUARANTINE_CONTAMINATION_DAYS,
                                d + QUARANTINE_CONTAMINATION_DAYS + 1):
                    if lo <= dd < hi:
                        q.add(u, dd, REASON_SUB_BAR)
    sources.append(f"near_miss_suspect:{n_near}")
    sources.append(f"sub_bar_suspect:{n_sub}")
    # 6. v10 (Claude, PREREG-v10 R5): ramp-suspect closure. A ramp
    # suspect whose window is already majority-quarantined has its
    # whole window quarantined: the open days are the ramp's low-
    # magnitude onset (boiling frog). Label-blind: reads q only.
    n_closed = n_closure_days = 0
    if cfg.ramp_closure:
        for user in sorted(q.ramp_suspect_entities):
            days = [d for d in window_days if d in by_user_day.get(user, {})]
            if not days:
                continue
            qd = sum(1 for d in days if (user, d) in q)
            if qd / len(days) >= cfg.ramp_closure_share and qd < len(days):
                n_closed += 1
                for d in days:
                    if (user, d) not in q:
                        q.add(user, d, REASON_RAMP_CLOSURE)
                        n_closure_days += 1
    sources.append(f"ramp_closure:{n_closed}:{n_closure_days}")
    q.built_from = {"train_window": [lo, hi], "sources": sources,
                    "total_entries": len(q.entries),
                    "disagreement_baseline": (
                        "champion baselines" if baselines is not None
                        else "none (canary only - auto build before fit)")}
    return q


def required_quarantine_set(records: list[DayRecord], train_start: int,
                            train_days: int, champion_cases=None,
                            confirmed_bad: frozenset = frozenset()) -> set:
    """The set the quarantine MUST cover (research §B.6 check 5):
    confirmed-bad entity-days in the window + contamination +/-7d +
    open-case entities' open windows. Returned for set-difference proof."""
    lo, hi = train_start, train_days
    req = set()
    for r in records:
        if (r.user_id, r.day) in confirmed_bad and lo <= r.day < hi:
            req.add((r.user_id, r.day))
            for d in range(r.day - QUARANTINE_CONTAMINATION_DAYS,
                           r.day + QUARANTINE_CONTAMINATION_DAYS + 1):
                if lo <= d < hi:
                    req.add((r.user_id, d))
    if champion_cases:
        for c in champion_cases:
            for d in range(c.day - QUARANTINE_CONTAMINATION_DAYS,
                           c.day + QUARANTINE_CONTAMINATION_DAYS + 1):
                if lo <= d < hi:
                    req.add((c.user_id, d))
    return req


def psi(expected_vals, actual_vals, bins: int = 10) -> float:
    """Population Stability Index between two samples of one feature.
    Bins are quantile edges of the expected (champion) distribution;
    deterministic (sorted values, no randomness). 0.0 when either side
    is degenerate. Production working threshold: PSI > 0.2 = drift."""
    import numpy as np
    e = np.asarray(sorted(expected_vals), dtype=float)
    a = np.asarray(sorted(actual_vals), dtype=float)
    if len(e) < 10 or len(a) < 10 or e[-1] == e[0]:
        return 0.0
    edges = np.unique(np.quantile(e, np.linspace(0, 1, bins + 1)))
    if len(edges) < 3:
        return 0.0
    e_hist, _ = np.histogram(e, bins=edges)
    a_hist, _ = np.histogram(a, bins=edges)
    e_pct = np.maximum(e_hist / max(e_hist.sum(), 1), 1e-4)
    a_pct = np.maximum(a_hist / max(a_hist.sum(), 1), 1e-4)
    return float(np.sum((a_pct - e_pct) * np.log(a_pct / e_pct)))

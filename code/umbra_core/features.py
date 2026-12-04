"""Shared feature layer + frozen baselines.

Features are computed ONCE per entity-day and read by all tactic-agents
(methods note §8: shared layer first, thin agents second). Baselines are
fitted on the frozen train window and versioned; scoring a day in the test
window always reads the train baseline, never the test data - that is what
makes replay possible.

Poisoning guards (proposal + methods note §4), all code:
  - long-vs-short at score time - v2 IMPLEMENTS this (Day 1 only
    described it) as a Mann-Kendall trend test over the trailing
    TREND_SPAN_DAYS weekdays (TREND detectors). It reads no fitted
    baseline, so no retrain can absorb a ramp into it;
  - v2 drift quarantine at fit time: an entity whose weekday series over
    the training window has Mann-Kendall z > DRIFT_Z is DRIFTING. It never trains its own new baseline: with a
    prior baseline version it keeps the prior entity baseline; without
    one its drifting features fall back to peer stats. Drifting entities
    are also excluded from peer/org stats. This is the control the Day 1
    retrain gate failure (low-and-slow ramp trained into "normal") needed;
  - entities with open cases are excluded from baseline refreshes
    (in v1: known-bad *train-window* days are excluded from fitting);
  - median-step cap of +-25% on any baseline refresh (refresh_median).
"""

from __future__ import annotations

import math
from collections import defaultdict

import numpy as np

from .config import DEFAULT, TREND_FEATURES, TREND_SHORT_DAYS, TREND_SPAN_DAYS, Config
from .records import DayRecord

# Numeric features per entity-day (multivariate detector input).
FEATURE_NAMES = [
    "logons", "failed_logons", "distinct_accounts", "distinct_hosts",
    "rdp_logons", "off_hours_logons", "proc_execs", "powershell",
    "cloud_api_calls", "distinct_apis", "egress_mb",
    "distinct_egress_dests", "discovery_queries",
    # v2
    "file_reads", "archive_events", "persist_events", "uac_events",
    "log_clears", "file_mods",
]
RARITY_FIELDS = ("dest_host", "process", "api_name", "egress_dest",
                 "persist_artifact", "elev_process")


def feature_vector(rec: DayRecord) -> np.ndarray:
    vals = [float(getattr(rec, f)) for f in FEATURE_NAMES]
    # log-scale the heavy-tailed ones so one feature cannot dominate.
    vals[10] = math.log1p(vals[10])  # egress_mb
    vals[13] = math.log1p(vals[13])  # file_reads (v2)
    return np.asarray(vals, dtype=float)


def hour_of_week(day: int, hour: int = 10) -> int:
    return (day % 7) * 24 + hour


def season_bucket(day: int) -> int:
    """v2: seasonal bucket = weekday (0) / weekend (1).

    v1 bucketed by hour_of_week with a fixed hour, i.e. by day-of-week:
    30 train days give 4-5 points per bucket, and a median/MAD from 4
    points is noise - out-of-sample robust z then blows past the 95th
    percentile far more than 5% of the time (measured Day 2: vol_*
    detectors firing on 12-19% of benign test days). Pooling to
    weekday/weekend gives ~21 and ~9 points. When telemetry carries real
    hour-of-day, the right design is hierarchical: use the fine bucket
    only when it has >= MIN_BASELINE_POINTS * 2 points, else pool."""
    return 0 if day % 7 < 5 else 1


def _median_mad(vals: list[float]):
    arr = np.asarray(vals, dtype=float)
    med = float(np.median(arr))
    mad = float(np.median(np.abs(arr - med))) * 1.4826
    return med, max(mad, 1.0)


def mann_kendall_z(vals: list[float]) -> float:
    """Mann-Kendall trend statistic as a z-score (no tie correction beyond
    the sign function; deterministic, O(n^2) on <= ~30 points).
    Positive z = monotonic increase. 0.0 for fewer than 8 points."""
    n = len(vals)
    if n < 8:
        return 0.0
    s = 0
    for i in range(n - 1):
        vi = vals[i]
        for j in range(i + 1, n):
            d = vals[j] - vi
            s += (d > 0) - (d < 0)
    var = n * (n - 1) * (2 * n + 5) / 18.0
    if s > 0:
        return (s - 1) / math.sqrt(var)
    if s < 0:
        return (s + 1) / math.sqrt(var)
    return 0.0


def sens_slope(vals: list[float]) -> float:
    """Sen's slope: median of all pairwise slopes (x_j - x_i) / (j - i).
    Robust companion to Mann-Kendall: separates a gradual ramp (small
    positive slope sustained) from a step change (one big jump). Pure
    function of the series; deterministic. 0.0 for fewer than 2 points."""
    slopes = []
    n = len(vals)
    for i in range(n - 1):
        for j in range(i + 1, n):
            slopes.append((vals[j] - vals[i]) / (j - i))
    if not slopes:
        return 0.0
    return float(np.median(np.asarray(slopes, dtype=float)))


def drift_canary(vals: list[float]) -> dict:
    """Drift canary for one (entity, feature) daily series: Mann-Kendall
    z + Sen's slope. A ramp-suspect series is monotonic up (z > 3) with a
    positive slope. MK alone is the canary (research §B.4: autocorrelation
    and step changes can fool it); the slope is what separates a gradual
    ramp from a one-day step. No fitted baseline is read, so no retrain
    can absorb it."""
    return {"mk_z": round(mann_kendall_z(vals), 3),
            "sen_slope": round(sens_slope(vals), 4)}


def long_short_disagreement(long_z: float | None, short_z: float | None) -> float:
    """Research §B.2: disagreement = long_z (vs 30d baseline) - short_z
    (vs trailing-7d baseline), signed. > +2 sustained = SLOW-RAMP
    SUSPECT (recent behaviour drifted from its own history while the
    short baseline already tracks it); < -2 = sudden change. None on
    either side (cold start) -> 0.0: no evidence, not a finding."""
    if long_z is None or short_z is None:
        return 0.0
    return float(long_z - short_z)


def short_window_z(hist: dict, day: int, feature: str, n: int = 7) -> float | None:
    """Robust z of today's value vs the trailing `n` days BEFORE today
    (days day-n..day-1). Today is excluded so a ramp day cannot dilute
    its own short baseline. None if fewer than 4 prior points."""
    vals = []
    for d in range(day - n, day):
        r = hist.get(d)
        if r is not None:
            vals.append(float(getattr(r, feature)))
    if len(vals) < 4:
        return None
    med, mad = _median_mad(vals)
    cur = hist.get(day)
    if cur is None:
        return None
    return (float(getattr(cur, feature)) - med) / mad


def weekday_series(hist: dict, day: int, feature: str, span: int) -> list[float]:
    """Weekday values of `feature` over calendar days day-span+1..day
    (weekends dropped: they carry a different level, not a trend)."""
    out = []
    for d in range(day - span + 1, day + 1):
        r = hist.get(d)
        if r is not None and d % 7 < 5:
            out.append(float(getattr(r, feature)))
    return out


def trailing_sum(hist: dict, day: int, feature: str, n: int) -> float | None:
    """Sum of feature over days day-n+1..day from an entity's history.
    Reads only the past (and today). None if any day is missing."""
    tot = 0.0
    for d in range(day - n + 1, day + 1):
        r = hist.get(d)
        if r is None:
            return None
        tot += float(getattr(r, feature))
    return tot


class Baselines:
    """Frozen baselines fitted on the train window [train_start, train_days)."""

    def __init__(self, cfg: Config = DEFAULT):
        self.cfg = cfg
        # entity -> feature -> hour_of_week -> (median, mad)
        self.seasonal: dict = defaultdict(dict)
        # entity -> (feature -> count dict) for rarity: value -> times seen
        self.rarity_counts: dict = defaultdict(lambda: defaultdict(dict))
        # peer group (team) -> feature -> (median, mad)
        self.peer: dict = defaultdict(dict)
        # org-wide -> feature -> (median, mad)
        self.org: dict = {}
        # Markov transition counts per entity: (a, b) -> count
        self.transitions: dict = defaultdict(dict)
        # v2: trailing-7-day-sum stats: (entity, feature) -> (median, mad)
        self.trend: dict = {}
        self.team_trend: dict = {}
        self.drifting: dict = {}  # entity -> {feature: z}
        self.quarantined: list = []  # entities that kept the prior baseline
        self.warm_started: list = []  # v5: entities warm-started from the champion baseline
        self.fitted_days: tuple = (0, 0)
        # v3: quarantine + training-set provenance (retrain gate check 5).
        self.trained_keys: set = set()  # (user, day) pairs that trained
        self.trained_users: frozenset = frozenset()
        self.quarantine_version: str = ""

    def fit(self, records: list[DayRecord],
            confirmed_bad: frozenset = frozenset(),
            prior: "Baselines | None" = None, quarantine=None,
            require_quarantine: bool = False, warm_start: bool = False):
        """quarantine (v3): a Quarantine object; its entries are excluded
        from training. require_quarantine=True FAILS CLOSED (raises) when
        no quarantine set is supplied - a retrain that cannot prove its
        training set is clean does not run. The calibration bank inside
        DetectorBank.fit calls fit() without a quarantine: that baseline
        is calibration-only, never shipped, and is labelled as such.
        warm_start (v5): only the retrain path passes True, for the
        challenger only. Entities in the quarantine set or in
        prior.drifting get the CHAMPION's per-entity baseline copied
        instead of a freshly fitted (quarantine-thinned) one, so a
        fully-quarantined entity keeps a real baseline instead of
        falling back to peer stats. Warm-start copies baselines, never
        training records: trained_keys is unchanged, so gate checks 5
        and 6 are unaffected in definition. Deterministic: a pure copy
        of frozen structures, no RNG, no wall-clock."""
        if require_quarantine and quarantine is None:
            raise ValueError(
                "retrain refused: no quarantine set supplied (fail closed)")
        cfg = self.cfg
        lo, hi = cfg.train_start, cfg.train_days
        train = [r for r in records if lo <= r.day < hi]
        if confirmed_bad:
            # Poisoning guard: analyst-confirmed malicious entity-days never
            # contribute to a baseline (proposal §Security model).
            train = [r for r in train if (r.user_id, r.day) not in confirmed_bad]
        if quarantine is not None:
            qkeys = quarantine.keys()
            train = [r for r in train if (r.user_id, r.day) not in qkeys]
            self.quarantine_version = quarantine.version
        # Provenance: the exact training set, for gate check 5's
        # set-difference proof (quarantine ∩ trained == empty).
        self.trained_keys = {(r.user_id, r.day) for r in train}
        # P-FLEETGRAPH: entities with at least one baseline day (novelty
        # against an entity's OWN history needs that history to exist)
        self.trained_users = frozenset(u for u, _ in self.trained_keys)
        self.fitted_days = (lo, hi)
        n = TREND_SHORT_DAYS

        per_entity = defaultdict(list)
        for r in train:
            per_entity[r.user_id].append(r)
        hist = {u: {r.day: r for r in recs} for u, recs in per_entity.items()}

        # --- v2 drift detection: Mann-Kendall monotonic trend over the
        # weekday values of the whole training window. A low-and-slow ramp
        # is monotonic; stationary benign noise is not. (A first-7 vs
        # last-7 level test was tried first and flagged 19-31 benign
        # entities per fit - rejected, measured Day 2.)
        roll: dict = {}
        for user in sorted(per_entity):
            for f in TREND_FEATURES:
                sums = [s for s in (trailing_sum(hist[user], d, f, n)
                                    for d in range(lo + n - 1, hi))
                        if s is not None]
                roll[(user, f)] = sums
                series = weekday_series(hist[user], hi - 1, f, hi - lo)
                z = mann_kendall_z(series)
                if z > cfg.drift_z:
                    self.drifting.setdefault(user, {})[f] = round(z, 3)
        # Drift flags are STICKY across baseline versions: an entity flagged
        # in the prior version stays drifting until a human clears it. A
        # ramp that is already half-absorbed into the new window can look
        # flat inside that window (measured Day 2: u144).
        if prior is not None:
            for user, feats in prior.drifting.items():
                if user in per_entity:
                    for f, z in feats.items():
                        self.drifting.setdefault(user, {}).setdefault(f, z)

        # v5 warm-start set: users appearing in the quarantine keys (any
        # quarantined entity-day in the train window) OR users in
        # prior.drifting (sticky drift from the champion). Only used when
        # warm_start=True; the main score_all path never passes True.
        warm_start_users: set = set()
        if warm_start and prior is not None:
            if quarantine is not None:
                warm_start_users |= {u for (u, _d) in quarantine.keys()}
            warm_start_users |= set(prior.drifting)
        if warm_start and prior is not None and warm_start_users:
            # Fail closed: the champion baseline being copied was fitted
            # with confirmed_bad excluded and its own quarantine, so it
            # contains no known-bad record for that entity by
            # construction. Assert it rather than assume it.
            bad_keys = set(confirmed_bad)
            for user in sorted(warm_start_users):
                user_trained = {(u, d) for (u, d) in prior.trained_keys
                                if u == user}
                if user_trained & bad_keys:
                    raise ValueError(
                        f"warm-start refused: champion baseline for {user} "
                        "was trained on a known-bad day")

        # v6 narrow scope: keep only fully-quarantined entities (no
        # un-quarantined train record left in this window). Muse's Day 3
        # measurement: the broad set (88 entities) recovers 9 u144 days
        # and newly loses 3 u166 slowramp days; the narrow set tests
        # whether the recovery needs the broad copy at all.
        if warm_start == "narrow" and warm_start_users:
            warm_start_users = {u for u in warm_start_users
                                if u not in per_entity}
        self.warm_start_scope = (warm_start if isinstance(warm_start, str)
                                 else ("broad" if warm_start else "off"))

        per_team = defaultdict(lambda: defaultdict(list))
        per_org = defaultdict(list)
        team_roll = defaultdict(list)
        for r in train:
            if r.user_id in self.drifting:
                continue  # drifting entities never shape peer/org stats
            for f in FEATURE_NAMES:
                per_team[r.team][f].append(float(getattr(r, f)))
                per_org[f].append(float(getattr(r, f)))
        for (user, f), sums in roll.items():
            if user not in self.drifting and sums:
                team = per_entity[user][0].team
                team_roll[(team, f)].extend(sums)

        for user, recs in sorted(per_entity.items()):
            if (user in self.drifting or user in warm_start_users) \
                    and prior is not None:
                # Quarantine: keep the PRIOR version of this entity's
                # baseline instead of training the drift into "normal".
                # v5: the condition is widened to warm-start users, so a
                # warm-start user who DOES have train records still gets
                # the champion baseline instead of a freshly fitted
                # (quarantine-thinned) one. The continue is unchanged
                # (no fresh fitting for that user).
                self.quarantined.append(user)
                if user in warm_start_users and user not in self.drifting:
                    self.warm_started.append(user)
                for f in FEATURE_NAMES:
                    if (user, f) in prior.seasonal:
                        self.seasonal[(user, f)] = dict(prior.seasonal[(user, f)])
                for field in RARITY_FIELDS:
                    if (user, field) in prior.rarity_counts:
                        self.rarity_counts[(user, field)] = dict(
                            prior.rarity_counts[(user, field)])
                self.transitions[user] = dict(prior.transitions.get(user, {}))
                for f in TREND_FEATURES:
                    if (user, f) in prior.trend:
                        self.trend[(user, f)] = prior.trend[(user, f)]
                continue
            drift_feats = self.drifting.get(user, {})
            for f in FEATURE_NAMES:
                if f in drift_feats:
                    continue  # no prior: drifting feature -> peer fallback
                buckets: dict[int, list] = defaultdict(list)
                for r in recs:
                    buckets[season_bucket(r.day)].append(float(getattr(r, f)))
                for how, vals in buckets.items():
                    if len(vals) >= 4:
                        med, mad = _median_mad(vals)
                        # v8 P4(b): slew cap on a refit (the refresh_median
                        # guard the module docstring promises but nothing
                        # called). When a prior baseline exists (the
                        # retrain path: the challenger refits against the
                        # champion), one refit moves a seasonal median or
                        # MAD by at most 25% from the prior value for the
                        # same (entity, feature, bucket), so 10 new benign
                        # days cannot drag the baseline onto an attack.
                        # Without a prior (the main path) there is nothing
                        # to cap against and the fit is unchanged.
                        if prior is not None:
                            prev = prior.seasonal.get((user, f), {}).get(how)
                            if prev is not None:
                                med = refresh_median(prev[0], med)
                                mad = refresh_median(prev[1], mad)
                        self.seasonal[(user, f)][how] = (med, mad)
            # rarity counts, partitioned by entity x context
            for r in recs:
                for field in RARITY_FIELDS:
                    d = self.rarity_counts[(user, field)]
                    d[getattr(r, field)] = d.get(getattr(r, field), 0) + 1
            # Markov transitions over semantic categories
            trans: dict = defaultdict(int)
            for r in recs:
                seq = r.categories
                for a, b in zip(seq, seq[1:]):
                    trans[(a, b)] += 1
            self.transitions[user] = dict(trans)
            for f in TREND_FEATURES:
                if f in drift_feats or len(roll.get((user, f), [])) < n:
                    continue
                self.trend[(user, f)] = _median_mad(roll[(user, f)])

        # v5 warm-start second pass: users with NO train records at all
        # (all their train-window records were quarantined) never enter
        # the per-entity loop above, so they get no baseline of any kind
        # without this pass. Copy the same four structures from the
        # champion, with the same presence guards. Where the champion
        # itself had no baseline for a feature, warm-start degrades to
        # peer fallback for that feature (a safety property: warm-start
        # can only restore a baseline the champion actually had).
        if warm_start and prior is not None:
            for user in sorted(warm_start_users):
                if user in per_entity or user in self.quarantined:
                    continue
                self.quarantined.append(user)
                self.warm_started.append(user)
                for f in FEATURE_NAMES:
                    if (user, f) in prior.seasonal:
                        self.seasonal[(user, f)] = dict(prior.seasonal[(user, f)])
                for field in RARITY_FIELDS:
                    if (user, field) in prior.rarity_counts:
                        self.rarity_counts[(user, field)] = dict(
                            prior.rarity_counts[(user, field)])
                self.transitions[user] = dict(prior.transitions.get(user, {}))
                for f in TREND_FEATURES:
                    if (user, f) in prior.trend:
                        self.trend[(user, f)] = prior.trend[(user, f)]

        for team, feats in per_team.items():
            for f, vals in feats.items():
                self.peer[(team, f)] = _median_mad(vals)
        for f, vals in per_org.items():
            self.org[f] = _median_mad(vals)
        for key, vals in team_roll.items():
            self.team_trend[key] = _median_mad(vals)
        return self

    def seasonal_z(self, rec: DayRecord, feature: str) -> float | None:
        """Robust z of a value vs the entity's own hour-of-week baseline."""
        stats = self.seasonal.get((rec.user_id, feature), {}).get(
            season_bucket(rec.day))
        if stats is None:
            return None  # cold start: caller falls back to peer/org
        med, mad = stats
        return (float(getattr(rec, feature)) - med) / mad

    def peer_z(self, rec: DayRecord, feature: str) -> float:
        stats = self.peer.get((rec.team, feature)) or self.org.get(feature)
        if stats is None:
            # v14.1: no baseline-window record anywhere (an input that
            # starts inside the scored window). No reference, no deviation;
            # before, a KeyError crashed the run.
            return 0.0
        med, mad = stats
        return (float(getattr(rec, feature)) - med) / mad

    def trend_z(self, rec: DayRecord, feature: str, hist: dict) -> float:
        """v2 long-vs-short, version-independent: Mann-Kendall z of the
        entity's weekday values over the trailing TREND_SPAN_DAYS days
        (past and today only). Reads no fitted baseline at all, so a
        retrain cannot teach it that a ramp is normal."""
        return mann_kendall_z(weekday_series(hist, rec.day, feature,
                                             TREND_SPAN_DAYS))


def refresh_median(old_med: float, new_med: float, max_step: float = 0.25) -> float:
    """Poisoning guard: one refresh moves a baseline median by at most 25%."""
    lo, hi = old_med * (1 - max_step), old_med * (1 + max_step)
    return min(max(new_med, lo), hi)


def rarity(counts: dict, value, alpha: float = 1.0) -> float:
    """Smoothed rarity, proposal §Anomaly scoring. Higher = rarer."""
    total = sum(counts.values())
    p = (counts.get(value, 0) + alpha) / (total + alpha * (len(counts) + 1))
    return -math.log(p)

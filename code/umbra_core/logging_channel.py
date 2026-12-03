"""LOGGING channel - telemetry-gap evidence (research §A.6, v5.1 Bromiley).

A gap is not "no data": it is data about the pipeline, measured against
an expected-volume model. One channel, four sub-detectors (A.2), all pure
functions of (frozen baseline version, event slice):

  (a) expected-volume drop - per-entity seasonal median/MAD of daily
      log-event counts (weekday/weekend buckets, same pooling rule as
      features.season_bucket); volume == 0 on a channel whose expected
      rate is >= 100/day scores +40;
  (b) sequence-number gaps - EventRecordID / auditd-seq jump in the day;
      a jump >= 5 unexplained by rollover scores +50; small jumps
      (<= GAP_SEQ_ROLLOVER_MAX) with no tamper event are rollover;
  (c) heartbeat miss - agent dead-man's switch; +30;
  (d) tamper-event-followed-by-silence - a 1102/104/1100/7036/6006-without-
      6005 in the window AND a volume drop or heartbeat miss; +60 (the
      wipe pattern).

v5.1 (Bromiley "What Event Logs?"): the generator's stealth day used to
be the loudest possible tamper (clear + seq jump + dead heartbeat +
tombstone). The talk is about attackers who are strictly quieter:
  (e) silent_suppression +50 - volume 0, heartbeat ALIVE, no tamper,
      expected >= 100. The host is up and the agent is alive, yet no logs
      arrive and no tombstone explains it. That combination is more
      suspicious than a dead host, not less. It catches Mimikatz
      event::drop and Invoke-Phant0m, which write no 1102 by construction.
      ASSUMPTION: the heartbeat is transported independently of the
      Windows EventLog pipeline. If it shares that path, disable this
      component (config GAP_SILENT_SUPPRESSION_ENABLED) and record the
      gap as a known blind spot.
  (f) flood_rollover +40 - volume >= 3x expected AND seq jump over the
      threshold. The attacker shrinks MaxSize, then floods the log so it
      wraps; the evidence is destroyed by abundance, not absence.
  (g) log_full +30 - a 1104 (log full, do-not-overwrite) or 1105 (auto
      backup) is present. 1104 followed by silence totals 70.
  (h) repeat_clear +20 - log_clears >= 2 in a day, or clears on >= 3 days
      in a rolling 7-day window. One admin clear is maintenance; a host
      that clears repeatedly is an operator working.
  (i) partial_drop +25 - 0 < volume < 0.2x expected. A mid-day stop, or
      selective-channel bleed-through.
  Fleet suppression has a tamper carve-out (v5.1): a fleet-wide gap
  suppresses only when NO host in that fleet-day has a tamper event.
  A coordinated attacker can produce a fleet-wide gap too; the SIEM
  compromise caveat is the reason.
  NOT in v5.1: evtx_tamper (Tier-1 raw-.evtx scan, needs a new data
  source). Surgical single-record deletion scores 0 from the event
  stream by design; it is unmeasurable by this channel, not covered
  by a high gap score.

Gap score caps at 100 per (host, channel, day). An explanation lookup
subtracts NOTHING - it sets explanation_code; the score stands and the
reason travels with it. The one exception is fleet-wide suppression: a
gap on >= 50% of entities the same day with no tamper anywhere is a
pipeline incident, recorded with its score but suppressed from
surfacing as host cases.

The channel is an EVIDENCE CHANNEL, not a detector family: it never
appears in DETECTORS, never gets a percentile, and never feeds the
Isolation Forest. It is read by risk.build_cases, where the narrow
corroboration exception lives (see risk.py).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

import numpy as np

from .config import (DEFAULT, GAP_RECON_POINTS, RECON_INTERIOR_MIN, Config)
from .features import _median_mad, season_bucket
from .records import DayRecord

# Score components (research §A.6), day-granularity adaptation stated
# in config.py. A channel whose expected daily volume is under 100
# events is not "active" enough for a zero-volume day to mean anything.
GAP_ZERO_VOLUME_MIN_EXPECTED = 100.0
GAP_ZERO_VOLUME_POINTS = 40
GAP_SEQ_POINTS = 50
GAP_AUDITD_LOST_POINTS = 30
GAP_HEARTBEAT_POINTS = 30
GAP_TAMPER_SILENCE_POINTS = 60
GAP_SCORE_CAP = 100
# v5.1 Bromiley components.
GAP_SILENT_SUPPRESSION_POINTS = 50
GAP_FLOOD_ROLLOVER_POINTS = 40
GAP_FLOOD_MULTIPLIER = 3.0
GAP_LOG_FULL_POINTS = 30
GAP_REPEAT_CLEAR_POINTS = 20
GAP_REPEAT_CLEAR_DAYS = 3  # clears on >= this many days in 7 days
GAP_PARTIAL_DROP_POINTS = 25
GAP_PARTIAL_DROP_FRACTION = 0.2
GAP_NORMAL_BAND_LO = 0.5  # rollover explanation needs volume in band
GAP_NORMAL_BAND_HI = 2.0


@dataclass
class GapEvent:
    user_id: str
    day: int
    score: float
    components: dict = field(default_factory=dict)  # name -> points
    explanation_code: str = "unexplained"
    suppressed: bool = False  # fleet-wide: recorded, never surfaces
    tamper_event: bool = False
    expected_volume: float = 0.0
    observed_volume: int = 0

    def key(self) -> str:
        return f"{self.user_id}:{self.day}"


class GapModel:
    """Frozen expected-volume baselines for the LOGGING channel.

    Fitted on the train window (known-bad days excluded, same poisoning
    rule as Baselines.fit). One median/MAD per (entity, weekday/weekend
    bucket) over vol_log_events. Versioned with the baseline version it
    was fitted against; scoring a test day always reads the train
    baseline, never test data.
    """

    def __init__(self, cfg: Config = DEFAULT):
        self.cfg = cfg
        self.expected: dict = {}  # (user, bucket) -> (median, mad)
        self.fitted_days: tuple = (0, 0)
        self.baseline_version: str = ""

    def fit(self, records: list[DayRecord], baseline_version: str = "",
            confirmed_bad: frozenset = frozenset()) -> "GapModel":
        cfg = self.cfg
        lo, hi = cfg.train_start, cfg.train_days
        buckets: dict = defaultdict(list)
        for r in records:
            if lo <= r.day < hi and (r.user_id, r.day) not in confirmed_bad:
                buckets[(r.user_id, season_bucket(r.day))].append(
                    float(r.vol_log_events))
        for key, vals in sorted(buckets.items()):
            if len(vals) >= 4:
                self.expected[key] = _median_mad(vals)
        self.fitted_days = (lo, hi)
        self.baseline_version = baseline_version or cfg.baseline_version
        return self

    def expected_volume(self, rec: DayRecord) -> float:
        stats = self.expected.get((rec.user_id, season_bucket(rec.day)))
        return float(stats[0]) if stats else 0.0

    def score(self, rec: DayRecord, fleet_fraction: float = 0.0,
              fleet_has_tamper: bool = False,
              clears_last_7d: int = 0) -> GapEvent:
        """Pure function of (frozen baseline, today's record, fleet state,
        7-day clear history). Deterministic: no randomness, no wall clock,
        no dict-order input. Thresholds read from self.cfg so the sweep
        can vary them per config."""
        cfg = self.cfg
        expected = self.expected_volume(rec)
        components: dict[str, float] = {}
        # (a) expected-volume drop: zero events on an active channel.
        zero_volume = rec.vol_log_events == 0 and expected >= GAP_ZERO_VOLUME_MIN_EXPECTED
        if zero_volume:
            components["zero_volume"] = GAP_ZERO_VOLUME_POINTS
        # (b) sequence-number gap, unexplained by rollover.
        if rec.seq_gap_max > cfg.gap_seq_rollover_max:
            components["seq_gap"] = GAP_SEQ_POINTS
        # auditd lost counter grew: genuine missing data. Windows 4612
        # (audit-message queue exhausted) folds into this bucket.
        if rec.auditd_lost_delta > 0:
            components["auditd_lost"] = GAP_AUDITD_LOST_POINTS
        # (c) heartbeat / dead-man's switch.
        if rec.heartbeat_missed:
            components["heartbeat_missed"] = GAP_HEARTBEAT_POINTS
        # (d) tamper event followed by silence (the wipe pattern).
        # tamper_event is the widened definition: 1102/104/1100/7036/
        # 6006-without-6005.
        if rec.tamper_event and (zero_volume or rec.heartbeat_missed):
            components["tamper_silence"] = GAP_TAMPER_SILENCE_POINTS
        # (e) v4 cross-source reconciliation: records the forwarder holds
        # that the host no longer has, from the interior of the ID range.
        recon = rec.recon_missing_interior >= RECON_INTERIOR_MIN
        if recon:
            components["recon_interior"] = GAP_RECON_POINTS
        # (f) v5.1 silent suppression: host up, agent alive, logs absent,
        # no tombstone. Mutually exclusive with tamper_silence (needs no
        # tamper) and with heartbeat_missed (needs the heartbeat alive).
        if cfg.gap_silent_suppression_enabled and zero_volume \
                and not rec.heartbeat_missed and not rec.tamper_event:
            components["silent_suppression"] = GAP_SILENT_SUPPRESSION_POINTS
        # (g) v5.1 flood rollover: volume spike AND seq jump. The attacker
        # shrinks MaxSize, then floods until the log wraps.
        if expected >= GAP_ZERO_VOLUME_MIN_EXPECTED \
                and rec.vol_log_events >= GAP_FLOOD_MULTIPLIER * expected \
                and rec.seq_gap_max > cfg.gap_seq_rollover_max:
            components["flood_rollover"] = GAP_FLOOD_ROLLOVER_POINTS
        # (h) v5.1 log full: 1104 (do-not-overwrite drop) or 1105 (backup).
        if rec.log_full_event:
            components["log_full"] = GAP_LOG_FULL_POINTS
        # (i) v5.1 repeat clear: >= 2 clears today, or clears on >= 3
        # days in the rolling 7-day window ending today (count includes
        # today; computed by the caller from the full records list).
        if rec.log_clears >= 2 or clears_last_7d >= GAP_REPEAT_CLEAR_DAYS:
            components["repeat_clear"] = GAP_REPEAT_CLEAR_POINTS
        # (j) v5.1 partial drop: some volume, far below expected. A
        # mid-day stop, or selective-channel bleed-through.
        if expected >= GAP_ZERO_VOLUME_MIN_EXPECTED and 0 < rec.vol_log_events \
                < GAP_PARTIAL_DROP_FRACTION * expected:
            components["partial_drop"] = GAP_PARTIAL_DROP_POINTS
        score = float(min(GAP_SCORE_CAP, sum(components.values())))

        # Suppression (v5.1 tamper carve-out): a fleet-wide gap suppresses
        # only when NO host in that fleet-day has a tamper event. A
        # coordinated multi-host tamper lifts suppression for the day;
        # the risk bar, the gap exception and the case budget still gate
        # surfacing.
        # v6 (Claude Day 3 reply): the carve-out is PER HOST, not per
        # fleet-day. v5.1 lifted suppression for the WHOLE fleet when any
        # one host had a tamper event that day. Measured on holdout seed
        # 20261201: one attacker's tamper landed on the collector-outage
        # day, suppression lifted fleet-wide, and 189 benign hosts were
        # scored as unexplained gaps (gap precision 0.11 on all three
        # holdout seeds vs 0.788 on the scored world). That is also an
        # attacker lever: one tamper during an outage floods the queue.
        # Now: a host with its OWN tamper evidence is exempt from
        # suppression (it is scored as usual, so the coordinated-attacker
        # case Muse raised still surfaces host by host); every other host
        # in a fleet-wide gap stays suppressed. fleet_has_tamper is kept
        # in the signature (callers unchanged) and recorded, not used.
        suppressed = (fleet_fraction >= cfg.gap_fleet_suppress_fraction
                      and not rec.tamper_event)
        # Explanation code (deterministic lookup; never reduces the score).
        # Precedence, first match wins.
        service_stop = (rec.tamper_1100 or rec.tamper_7036
                        or rec.tamper_6006_no_6005)
        in_normal_band = expected > 0 and GAP_NORMAL_BAND_LO * expected \
            <= rec.vol_log_events <= GAP_NORMAL_BAND_HI * expected
        if suppressed:
            explanation = "fleet_outage"
        elif recon:
            explanation = "unexplained"  # deletion after forwarding: no benign code
        elif "tamper_silence" in components and service_stop:
            explanation = "service_stopped"
        elif rec.log_full_event and zero_volume and not rec.tamper_event:
            explanation = "log_full"
        elif rec.tamper_event and not zero_volume and not rec.heartbeat_missed \
                and rec.seq_gap_max <= cfg.gap_seq_rollover_max:
            explanation = "maintenance"  # admin clear, telemetry stayed up
        elif rec.heartbeat_missed and not rec.tamper_event \
                and rec.seq_gap_max <= cfg.gap_seq_rollover_max and not zero_volume:
            explanation = "agent_restart"
        elif 0 < rec.seq_gap_max <= cfg.gap_seq_rollover_max \
                and not rec.tamper_event and in_normal_band:
            # Rollover needs all three: small jump, volume in its normal
            # band, no tamper. A jump with a volume drop is never rollover.
            explanation = "rollover"
        elif rec.auditd_lost_delta > 0 and not rec.tamper_event and not zero_volume:
            explanation = "collection_failure"
        else:
            explanation = "unexplained"
        return GapEvent(
            user_id=rec.user_id, day=rec.day, score=score,
            components={k: float(v) for k, v in sorted(components.items())},
            explanation_code=explanation,
            suppressed=suppressed,
            tamper_event=rec.tamper_event,
            expected_volume=round(expected, 1),
            observed_volume=rec.vol_log_events)


def fleet_gap_fractions(records: list[DayRecord]) -> dict[int, float]:
    """Per day: fraction of entities with zero log volume. A fleet-wide
    gap (>= 0.5) is a pipeline incident. Deterministic: counts only."""
    per_day: dict[int, list] = defaultdict(list)
    for r in records:
        per_day[r.day].append(1 if r.vol_log_events == 0 else 0)
    return {d: (sum(v) / len(v) if v else 0.0) for d, v in sorted(per_day.items())}


def fleet_tamper_by_day(records: list[DayRecord]) -> dict[int, bool]:
    """Per day: True when any record that day has a tamper event (widened
    definition). The fleet-suppression carve-out reads this map."""
    out: dict[int, bool] = {}
    for r in records:
        if r.tamper_event:
            out[r.day] = True
    return out


def clears_last_7d_by_key(records: list[DayRecord]) -> dict[tuple, int]:
    """Per (user, day): number of days with log_clears > 0 in the rolling
    7-day window ending today (days [day-6, day], today included).
    Computed from the full records list so early test days have a full
    window. Deterministic: counts only."""
    by_user: dict[str, list[int]] = defaultdict(list)
    for r in records:
        if r.log_clears > 0:
            by_user[r.user_id].append(r.day)
    out: dict[tuple, int] = {}
    for r in records:
        days = by_user.get(r.user_id, [])
        out[(r.user_id, r.day)] = sum(1 for d in days if r.day - 6 <= d <= r.day)
    return out

"""umbra_platform.core.spec: the pack contract (see docs/PLATFORM-ARCHITECTURE.md).

A pack is data plus small pure functions; umbra_platform.core.engine runs
it. Nothing here knows about security, reliability or any other domain.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class Record:
    """One entity in one window: numeric features f, string attributes s.
    key is "<kind>:<id>"; day is the window index (grain "1d" today)."""
    key: str
    kind: str
    day: int
    f: dict = field(default_factory=dict)
    s: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    """One detector over its calibrated floor on one record. label is the
    taxonomy leaf (an ATT&CK sub-technique, a failure mode); group is its
    parent (a tactic, a reliability family)."""
    detector_id: str
    family: str
    channel: str
    group: str
    label: str
    pct: float
    weight: float
    day: int
    key: str
    raw: float


@dataclass(frozen=True)
class DetectorSpec:
    """raw(record, ctx) -> float >= 0 (0 = no signal); label(record, ctx) ->
    taxonomy leaf. kinds: record kinds it reads (empty = all). novelty:
    subtract the entity's own baseline (train mean + novelty_sd * sd) before
    calibrating. fleet_damp: damp a day on which more than fleet_prevalence
    entities cross the train p99 (a fleet change, not one entity)."""
    id: str
    family: str
    channel: str
    raw: Callable
    label: Callable
    kinds: tuple = ()
    weight: float = 1.5
    novelty: bool = False
    fleet_damp: bool = False


@dataclass(frozen=True)
class GateSpec:
    """Case gate. A candidate needs risk >= t_surface, >= min_families
    detector families and >= min_channels channels that corroborate within
    span_days (None = no limit; lead_days lets a channel precede the others
    by that many days). A RULE-family finding at pct >= anchor_min_pct on an
    anchor channel lowers the channel need to 1 when rule_anchor is on."""
    t_surface: float
    min_channels: int
    channel_min_pct: float
    min_families: int = 2
    span_days: Optional[int] = None
    lead_days: tuple = ()                 # ((channel, days), ...)
    rule_anchor: bool = False
    anchor_min_pct: float = 0.999
    anchor_family: str = "RULE"
    anchor_channels: Optional[tuple] = None
    anchor_exclude: tuple = ()
    # P4: extra anchor families, and whether an anchor also waives the
    # min_families rule (default off: security and reliability unchanged)
    anchor_families: tuple = ()
    anchor_waives_families: bool = False
    # P6 / P4B: after a candidate case on an entity, a later candidate needs
    # min_families from findings NEWER than that candidate (stale evidence in
    # the risk window cannot resurface a case on its own). Default off.
    fresh_evidence: bool = False


@dataclass(frozen=True)
class ScoringSpec:
    """Calibration and risk constants of a pack."""
    min_pct: float = 0.95
    baseline_min_days: int = 5
    novelty_sd: float = 2.0
    fleet_prevalence: int = 5
    window_days: int = 7
    half_life_days: float = 2.0
    pack_cap: float = 40.0
    resurface_days: int = 3
    daily_budget: int = 8
    queue_max_wait: int = 2


@dataclass(frozen=True)
class PackSpec:
    """Everything the core needs to run a pack. context(world) -> ctx dict
    handed to every raw / label function; group_of(label) -> taxonomy
    parent; post_score(world, by_key_day, ctx) may add cross-record
    findings (sequence rules) in place; verdict(case, world) -> dict."""
    id: str
    version: str
    detectors: tuple
    gate: GateSpec
    scoring: ScoringSpec
    context: Callable
    group_of: Callable
    post_score: Optional[Callable] = None
    verdict: Optional[Callable] = None
    entity_kinds: tuple = ()

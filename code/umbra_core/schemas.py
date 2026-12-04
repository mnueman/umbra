"""umbra_core.schemas: the typed, versioned public contract.

Every object that crosses the package boundary (what an integrator reads
or stores) is one of the frozen dataclasses below, serialized ONE way:
canonical JSON (sorted keys, sets as sorted lists, floats rounded to
FLOAT_DIGITS decimals, no NaN or infinity, ASCII). Hashes and content ids
are taken over that canonical form, so two runs that agree to 6 decimal
places produce the same bytes on any platform.

Versioning rule: SCHEMA_VERSION changes its major part when a field is
removed or changes meaning, its minor part when a field is added. Every
object carries the version it was written with.

Inputs to the package are OCSF events (plain dicts, see
umbra_core.ocsf for the normalised event shape) plus a SourceManifest per
source. Outputs are FindingV1, CaseV1 (with VerdictV1 and
ProposedActionV1 inside) and a RunManifestV1 that pins every version and
hash the run depended on.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import math
from dataclasses import dataclass, field
from typing import Any, Iterable

SCHEMA_VERSION = "umbra.schema/1.2.0"   # 1.1.0: RunOutputV1.watchlist; 1.2.0: IncidentV1, RunOutputV1.incidents
FLOAT_DIGITS = 6

ENGINES = ("endpoint", "perimeter", "agnostic", "reliability", "code")  # platform: + reliability, code (additive)
VERDICTS = ("benign_explained", "needs_human", "suspicious", "malicious")
AUTO_CLEAR = ("pass", "fail", "not_attempted", "disabled")
SURFACED_VIA = ("corroborated", "rule_anchor", "gap_exception", "near_miss",
                "adjacency", "critical_asset", "agnostic_rule",
                "agnostic_corroborated", "perimeter_span", "watchlist")
ENTITY_KINDS = ("user", "host", "ip", "account", "domain", "network",
                "service", "sender", "unknown")


# --------------------------------------------------------------------------
# canonical serialization
# --------------------------------------------------------------------------
def canonical(obj: Any) -> Any:
    """Recursively convert obj into the canonical JSON-ready form.

    dataclasses become dicts, sets and frozensets become sorted lists,
    tuples become lists, floats are rounded to FLOAT_DIGITS (-0.0 becomes
    0.0), dict keys become strings. NaN and infinity raise ValueError:
    a public output must never carry them."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: canonical(getattr(obj, f.name))
                for f in dataclasses.fields(obj)}
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            raise ValueError("NaN or infinity in a public output")
        r = round(obj, FLOAT_DIGITS)
        return 0.0 if r == 0 else r
    if isinstance(obj, dict):
        return {str(k): canonical(v) for k, v in obj.items()}
    if isinstance(obj, (set, frozenset)):
        items = [canonical(v) for v in obj]
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(obj, (list, tuple)):
        return [canonical(v) for v in obj]
    if hasattr(obj, "item"):  # numpy scalar
        return canonical(obj.item())
    raise TypeError(f"not serializable in a public output: {type(obj).__name__}")


def canonical_json(obj: Any) -> str:
    """The one serialization of a public object."""
    return json.dumps(canonical(obj), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False)


def content_hash(obj: Any) -> str:
    """sha256 hex of the canonical JSON."""
    return hashlib.sha256(canonical_json(obj).encode("ascii")).hexdigest()


def content_id(prefix: str, *parts: Any) -> str:
    """Deterministic id: prefix + 16 hex chars of the hash of parts."""
    return f"{prefix}_{content_hash(list(parts))[:16]}"


# --------------------------------------------------------------------------
# shared pieces
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class EntityRef:
    """The entity a finding or case is about. kind is one of ENTITY_KINDS;
    id is the normalised identifier (user name, host name, IP, ...)."""
    kind: str
    id: str


@dataclass(frozen=True)
class RubricItem:
    """One triage rubric criterion: met or not, with the evidence ids that
    support it (code checks every cited id exists)."""
    criterion_id: str
    met: bool
    evidence_ids: tuple[str, ...] = ()


# --------------------------------------------------------------------------
# outputs
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class FindingV1:
    """One detector firing on one entity for one day.

    pct is the calibrated percentile of the raw score against the
    detector's own out-of-sample reference (0 to 1); weight is the
    detector's frozen contribution weight; agent is the ATT&CK tactic
    (one of the 15 Umbra agents) the finding feeds."""
    finding_id: str
    engine: str
    detector_id: str
    family: str
    channel: str
    agent: str
    technique: str
    sub_technique: str
    entity: EntityRef
    day: int
    date: str
    pct: float
    raw: float
    weight: float
    evidence_ids: tuple[str, ...] = ()
    schema: str = SCHEMA_VERSION


@dataclass(frozen=True)
class VerdictV1:
    """Triage outcome for one case. The verdict is decided by code (the
    decision table); llm_record is the structured completion record of
    the LLM call, when one was made, and explanation is LLM display text
    that never feeds a decision."""
    verdict: str
    confidence: str
    rubric: tuple[RubricItem, ...]
    reason_code: str | None
    injection_flag: bool
    residual_risk: float
    auto_clear: str
    escalated_by_conformance: bool = False
    conformance_violations: tuple[str, ...] = ()
    llm_record: dict | None = None
    explanation: str = ""
    schema: str = SCHEMA_VERSION


@dataclass(frozen=True)
class ProposedActionV1:
    """One response step a playbook proposes for a case. Nothing here has
    executed. tier 0 may run automatically; tier 1 requires an
    out-of-band human approval first (requires_approval True), except a
    STANDING pre-approval named in soar.STANDING_PRE_APPROVALS (P2
    workstation isolation on mass encryption), which approval_basis
    records; tier 2 actions are never proposed by code.

    approval_basis: "tier0" | "out_of_band" | "standing_pre_approval"."""
    action_id: str
    playbook_id: str
    playbook_version: str
    tier: int
    reversible: bool
    rollback: str | None
    requires_approval: bool
    approval_basis: str
    blocked: bool
    block_reason: str
    target: EntityRef
    idempotency_key: str
    schema: str = SCHEMA_VERSION


@dataclass(frozen=True)
class CaseV1:
    """One surfaced entity-day: the unit an analyst works.

    risk is the decayed per-entity risk from code; families and channels
    are the independent evidence sources that corroborated it;
    surfaced_via says which gate let it through (SURFACED_VIA)."""
    case_id: str
    engine: str
    entity: EntityRef
    day: int
    date: str
    risk: float
    families: tuple[str, ...]
    agents: tuple[str, ...]
    channels: tuple[str, ...]
    techniques: tuple[str, ...]
    finding_ids: tuple[str, ...]
    surfaced_via: str
    privileged: bool = False
    critical: bool = False
    verdict: VerdictV1 | None = None
    proposed_actions: tuple[ProposedActionV1, ...] = ()
    schema: str = SCHEMA_VERSION


@dataclass(frozen=True)
class DetectorCapability:
    """Whether one detector can run on a source, and if not, exactly which
    event class or attribute is missing."""
    detector_id: str
    engine: str
    agent: str
    runnable: bool
    missing: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceManifestV1:
    """The onboarding answer for one log source, measured from a sample of
    its events: what it emits, which detectors and agents it turns on,
    which ATT&CK (tactic, sub-technique) pairs it can support, and every
    gap with the missing fields named. Same sample, same manifest, byte
    for byte."""
    source_id: str
    formats: tuple[str, ...]
    lines: int
    unparsed_lines: int
    event_classes: dict
    attributes: tuple[str, ...]
    entity_attributed_share: float
    field_map_sha256: str
    field_map_approved: bool
    detectors: tuple[DetectorCapability, ...]
    agents_on: tuple[str, ...]
    agents_off: tuple[str, ...]
    claimable: tuple[str, ...]
    collected_no_detector: tuple[str, ...] = ()
    schema: str = SCHEMA_VERSION

    @property
    def manifest_sha256(self) -> str:
        return content_hash(self)


@dataclass(frozen=True)
class RunManifestV1:
    """Everything one run depended on, pinned. Replaying a run means
    supplying inputs whose input_sha256 matches and checking the output
    hash matches output_sha256."""
    core_version: str
    schema: str
    config_version: str
    config_sha256: str
    thresholds_sha256: dict
    baseline_version: str
    prompt_versions: dict
    input_sha256: str
    output_sha256: str
    engines_run: tuple[str, ...]
    source_manifests: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class IncidentV1:
    """What reaches a human (schema 1.2.0, umbra_core.alerting): one or
    more cases deduplicated by entity and time window, or a campaign
    across entities. status: "alert" (served on alert_day, inside the
    global daily cap), "expired" (waited past the queue limit; counted),
    "explained" (every case benign_explained by a verified registry),
    "suppressed" (matched an analyst's benign disposition), "demoted"
    (surfaced only through detectors demoted by analyst dispositions)."""
    incident_id: str
    entities: tuple[EntityRef, ...]
    case_ids: tuple[str, ...]
    engines: tuple[str, ...]
    techniques: tuple[str, ...]
    families: tuple[str, ...]
    first_day: int
    last_day: int
    first_date: str
    last_date: str
    max_risk: float
    severity: str
    multi_entity: bool               # a campaign across >= CAMPAIGN_MIN_ENTITIES entities
    status: str
    alert_day: int | None
    alert_date: str
    escalation_days: tuple[int, ...] = ()   # alerting-1.1.0: update alerts served
    over_cap: int = 0                       # alerting-1.4.0: malicious events served over the cap
    expired_days: tuple[int, ...] = ()       # days a queued alert/escalation expired (cap full); see alerting.cap_report
    schema: str = SCHEMA_VERSION


@dataclass(frozen=True)
class RunOutputV1:
    """The complete result of one run.

    cases: what surfaced through the corroboration gate (the analyst
    queue, inside the daily case budget, playbooks proposed).
    watchlist (schema 1.1.0): entity-days whose risk cleared the bar but
    whose evidence came from too few INDEPENDENT channels to surface (the
    near-miss shadow queue). Lower priority, no proposed actions, never a
    playbook. Measured on the synthetic scored world: 5.9 per day,
    precision 0.337, holding 60 of the 96 attack days that never became a
    case (see INTEGRATION.md, measured limits)."""
    findings: tuple[FindingV1, ...]
    cases: tuple[CaseV1, ...]
    manifest: RunManifestV1
    watchlist: tuple[CaseV1, ...] = ()
    incidents: tuple[IncidentV1, ...] = ()
    schema: str = SCHEMA_VERSION


def sorted_unique(xs: Iterable[str]) -> tuple[str, ...]:
    """Helper: a tuple of the distinct strings in xs, sorted."""
    return tuple(sorted(set(xs)))


def validate_case(c: CaseV1) -> list[str]:
    """Code-side contract check on one case. Returns a list of problems,
    empty when the case is valid. Used by tests and by the case sink
    adapter before anything leaves the package."""
    problems = []
    if c.engine not in ENGINES:
        problems.append(f"engine {c.engine!r}")
    if c.surfaced_via not in SURFACED_VIA:
        problems.append(f"surfaced_via {c.surfaced_via!r}")
    if c.entity.kind not in ENTITY_KINDS:
        problems.append(f"entity kind {c.entity.kind!r}")
    if c.verdict is not None:
        if c.verdict.verdict not in VERDICTS:
            problems.append(f"verdict {c.verdict.verdict!r}")
        if c.verdict.auto_clear not in AUTO_CLEAR:
            problems.append(f"auto_clear {c.verdict.auto_clear!r}")
    for a in c.proposed_actions:
        if a.tier not in (0, 1):
            problems.append(f"action {a.action_id} tier {a.tier} proposed")
        if a.tier == 1 and not a.requires_approval                 and a.approval_basis != "standing_pre_approval":
            problems.append(f"action {a.action_id} tier 1 without approval")
        if not a.idempotency_key:
            problems.append(f"action {a.action_id} without idempotency key")
    if not c.finding_ids and c.surfaced_via != "gap_exception":
        problems.append("case without findings")
    try:
        canonical_json(c)
    except (TypeError, ValueError) as e:
        problems.append(f"not canonical: {e}")
    return problems

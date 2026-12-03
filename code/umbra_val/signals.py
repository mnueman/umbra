"""Inter-agent signal bus (Day 4, validation v8, comms-spec.md + B5-B9).

One append-only bus replaces the implicit communication through shared
mutable state (risk.py folds, near-miss ledger, gap channel, SOAR
skeleton). Everything here is a pure function of (records, frozen
config): no wall clock, no dict iteration order, no LLM call, no new
randomness.

Design decisions, stated so a later reader can check them:

- Schema (B5, TIDIR ADR-0024 + Singh): every signal carries finding_id,
  producer (agent + detector id + version), finding_type, confidence in
  [0, 1], observed_time (day), root_evidence_ids, parent_finding_ids and
  expiry. publish() validates the payload at publish time and rejects
  anything broader before it reaches the bus. No raw telemetry on the
  bus: root_evidence_ids are id strings only, never records.
- Finding identity (comms-spec 2.3): "user:day:detector_id:pack" where
  pack is the risk pack key, i.e. detector_id. v7 reality forces one
  extension: a detector-day can emit several findings (multi-tactic map
  expansions, e.g. seq_token_manip emits 6), so the id also carries
  tactic and sub_technique, which are what distinguish them. The
  migration test asserts these ids are unique across the bus.
- Deterministic ordering (2.2): signals sort by (day, entity,
  sender_agent, sub, kind, claim, finding_ids); seq is assigned after
  the sort. Two runs on the same input produce the identical bus.
- Risk fold (2.6): bus_fold mirrors risk.entity_risk plus the
  build_cases gap leg, field for field, including the per-detector pack
  cap, the multi-tactic bonus and the 2-day window (CORROBORATE ttl 2
  is exactly that window). The migration test asserts equality with the
  v7 fold for every entity-day on all 5 worlds. NOTHING new may change
  a score in v8 (prereg D4):
    * flood damping (2.5) is computed and recorded, but NOT applied to
      the shipped fold: 3 entity-days on the scored world exceed the
      limit of 5, so applying it would move v7 numbers. Application is
      a Day 5 pre-registered change. bus_fold takes apply_damping as
      an explicit opt-in so the effect is measurable, never silent.
    * the ancestry discount (B6) is computed as a diagnostic and
      tested by the chaos test, but NOT applied to the fold: applying
      it is a new corroboration rule, not a migration.
    * WATCH / ESCALATE / RESPONSE_REQUEST / GATE_DECISION never enter
      the fold.
- Ancestry (B6): ancestry(finding) = its root_evidence_ids plus the
  ancestry of its parents. Two findings corroborate only if ancestries
  are disjoint. Co-derived findings are discounted by the ADR rule
  P(Incident|FA,FB) = P(Incident|FA) + (1-OverlapRatio)*P(FB|not FA),
  with OverlapRatio the Jaccard overlap of the two ancestries. On v7
  real data every finding carries a distinct singleton ev id, so
  ancestry-disjoint holds trivially there; the chaos test proves the
  rule on synthetic chained findings.
- Typed ledger (B7): observation / hypothesis / decision / approval,
  each with origin, author, version, confidence, evidence refs, expiry.
  Only code authors decision/approval records (enforced: an LLM author
  appending one raises). A poisoned record is quarantinable with
  rollback of everything derived from it (transitive parents/refs).
- Threads + fusion (B8): a case is a thread spanning the campaign, not
  the day. A new case fuses into the most similar open thread for the
  same entity when similarity >= the single analyst-controlled knob
  (cfg.bus_fusion_threshold); else it starts a new thread. Fusion never
  destroys components: every thread stores all component case ids.
- Three-valued reporting (B9): every agent reports per channel per day
  true / false / unknown. Silence is UNKNOWN, never benign. The ledger
  carries source_health per channel per day as its own field. The fold
  never reads a "false" as benign evidence: it only sums findings.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass, field

from .config import (BUS_FLOOD_LIMIT, BUS_FUSION_THRESHOLD, BUS_TTL_DAYS,
                     DEFAULT, GAP_POINTS_CAP, GAP_POINTS_PER_SCORE, TACTICS,
                     Config)
from .detectors import NON_CORROBORATING

KINDS = ("CORROBORATE", "WATCH", "ESCALATE", "RETRACT", "RESPONSE_REQUEST",
         "GATE_DECISION")
TACTIC_NAMES = [t for t, _, _, _ in TACTICS]
CHANNELS = ("host", "exec", "api", "egress_dest", "auth", "egress_vol",
            "discovery", "multi", "seq", "rdp", "files", "persistence",
            "elevation", "proc_access", "eventlog", "intel", "logging",
            "adjacency")
GAP_DETECTOR_ID = "gap_logging"
GAP_AGENT = "Stealth"  # Day 3: Stealth owns the LOGGING (absence) channel
LEG2_TACTICS = ("Lateral Movement", "Privilege Escalation")
LEG1_TACTIC = "Credential Access"
WATCH_CLAIM = "watch-leg2"
ESCALATE_CLAIM = "escalate-analyst"
REQUEST_CLAIM = "request-soar-tier"
GATE_DECISION_CODE = "NEEDS_HUMAN"  # v8: auto-clear OFF and SOAR executes
# nothing automatically, so every SOAR request needs a human. The code
# gate states that; it never approves an action in v8.
RECORD_TYPES = ("observation", "hypothesis", "decision", "approval")
HEALTH_VALUES = ("healthy", "unknown", "degraded")
REPORT_VALUES = ("true", "false", "unknown")


class SchemaViolation(ValueError):
    """A publish payload failed schema validation: rejected before the bus."""


# ---------------------------------------------------------------------------
# Signal record (comms-spec 2.1 + B5)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Signal:
    seq: int
    day: int
    sender_agent: str
    entity: str
    tactic: str
    sub: str
    finding_ids: tuple
    kind: str
    claim: str
    confidence: float
    ttl_days: object  # int or None (None = permanent)
    parents: tuple  # parent signal seqs
    source_channel: str
    finding_type: str
    producer_detector: str
    producer_version: str
    root_evidence_ids: tuple
    parent_finding_ids: tuple
    expiry_day: object  # int or None (None = permanent)
    registry_ref: str = ""
    thread_id: str = ""
    status: str = "valid"  # "valid" or "invalid" (RETRACT without binding)
    weight: float = 0.0  # fold input: detector weight (frozen config)
    pct: float = 0.0  # fold input: calibrated percentile
    family: str = ""  # fold input: detector family
    gap_score: float = 0.0  # fold input: gap points source (gap signals)

    def sort_key(self):
        return (self.day, self.entity, self.sender_agent, self.sub,
                self.kind, self.claim, self.finding_ids)

    def key(self) -> str:
        """Stable human-readable identity (seq excluded: assigned last)."""
        return (f"{self.kind}:{self.entity}:{self.day}:{self.sender_agent}:"
                f"{self.claim}:{','.join(self.finding_ids)}")


# Allowed payload keys for publish(): exactly the schema, nothing broader.
PAYLOAD_KEYS = frozenset({
    "day", "sender_agent", "entity", "tactic", "sub", "finding_ids", "kind",
    "claim", "confidence", "parents", "source_channel", "finding_type",
    "producer_detector", "producer_version", "root_evidence_ids",
    "parent_finding_ids", "registry_ref", "thread_id", "weight", "pct",
    "family", "gap_score",
})


def finding_id(f) -> str:
    """Canonical finding id (comms-spec 2.3, extended: tactic + sub).

    "user:day:detector_id:pack", pack = detector_id (the risk pack key).
    The tactic:sub suffix is required because a v7 detector-day can emit
    several findings (multi-tactic map expansions); without it the six
    seq_token_manip findings would collapse to one id and the fold
    would lose five of them. The migration test asserts uniqueness.
    """
    return (f"{f.user_id}:{f.day}:{f.detector_id}:{f.tactic}:"
            f"{f.sub_technique or '-'}")


def _check_str(name, value, allow_empty=False):
    if not isinstance(value, str) or (not allow_empty and value == ""):
        raise SchemaViolation(f"{name} must be a non-empty str, got {value!r}")
    if len(value) > 256:
        raise SchemaViolation(f"{name} exceeds 256 chars")


def _check_id_tuple(name, value):
    if not isinstance(value, (tuple, list)):
        raise SchemaViolation(f"{name} must be a tuple/list of id strings")
    for v in value:
        if not isinstance(v, str) or v == "" or len(v) > 128:
            raise SchemaViolation(f"{name} entries must be non-empty id "
                                  f"strings <= 128 chars, got {v!r}")
        if isinstance(v, dict):
            raise SchemaViolation(f"{name} must be ids, never raw records")


def validate_payload(payload: dict, cfg: Config = DEFAULT) -> dict:
    """Schema-enforced publish validation (B5). Returns a normalised copy.

    Rejects: unknown keys (anything broader than the schema), unknown
    kind/agent/channel, confidence outside [0, 1], empty finding_ids for
    CORROBORATE/WATCH, missing root evidence for CORROBORATE, raw
    telemetry smuggled as dicts or oversized blobs, negative day, bad
    types. A rejected payload never reaches the bus.
    """
    if not isinstance(payload, dict):
        raise SchemaViolation("payload must be a dict")
    extra = set(payload) - PAYLOAD_KEYS
    if extra:
        raise SchemaViolation(f"payload carries fields outside the schema: "
                              f"{sorted(extra)}")
    missing = PAYLOAD_KEYS - set(payload)
    if missing:
        raise SchemaViolation(f"payload missing schema fields: "
                              f"{sorted(missing)}")
    p = dict(payload)
    if not isinstance(p["day"], int) or p["day"] < 0:
        raise SchemaViolation(f"day must be a non-negative int, got "
                              f"{p['day']!r}")
    if p["sender_agent"] not in TACTIC_NAMES:
        raise SchemaViolation(f"unknown sender_agent {p['sender_agent']!r}")
    _check_str("entity", p["entity"])
    if p["tactic"] != "" and p["tactic"] not in TACTIC_NAMES:
        raise SchemaViolation(f"unknown tactic {p['tactic']!r}")
    _check_str("sub", p["sub"], allow_empty=True)
    _check_id_tuple("finding_ids", p["finding_ids"])
    p["finding_ids"] = tuple(sorted(p["finding_ids"]))
    if p["kind"] not in KINDS:
        raise SchemaViolation(f"unknown kind {p['kind']!r}")
    if p["kind"] in ("CORROBORATE", "WATCH") and not p["finding_ids"]:
        raise SchemaViolation(f"{p['kind']} requires non-empty finding_ids")
    _check_str("claim", p["claim"])
    if not isinstance(p["confidence"], (int, float)) \
            or not 0.0 <= float(p["confidence"]) <= 1.0:
        raise SchemaViolation(f"confidence must be in [0, 1], got "
                              f"{p['confidence']!r}")
    p["confidence"] = float(p["confidence"])
    if not isinstance(p["parents"], (tuple, list)) or \
            any(not isinstance(s, int) or s < 0 for s in p["parents"]):
        raise SchemaViolation("parents must be a tuple of non-negative seqs")
    p["parents"] = tuple(sorted(p["parents"]))
    if p["source_channel"] != "" and p["source_channel"] not in CHANNELS:
        raise SchemaViolation(f"unknown source_channel "
                              f"{p['source_channel']!r}")
    _check_str("finding_type", p["finding_type"])
    _check_str("producer_detector", p["producer_detector"])
    _check_str("producer_version", p["producer_version"])
    _check_id_tuple("root_evidence_ids", p["root_evidence_ids"])
    p["root_evidence_ids"] = tuple(sorted(p["root_evidence_ids"]))
    if p["kind"] == "CORROBORATE" and not p["root_evidence_ids"]:
        raise SchemaViolation("CORROBORATE requires root_evidence_ids")
    _check_id_tuple("parent_finding_ids", p["parent_finding_ids"])
    p["parent_finding_ids"] = tuple(sorted(p["parent_finding_ids"]))
    _check_str("registry_ref", p["registry_ref"], allow_empty=True)
    _check_str("thread_id", p["thread_id"], allow_empty=True)
    for num in ("weight", "pct", "gap_score"):
        if not isinstance(p[num], (int, float)) or float(p[num]) < 0:
            raise SchemaViolation(f"{num} must be a non-negative number, "
                                  f"got {p[num]!r}")
        p[num] = float(p[num])
    if not 0.0 <= p["pct"] <= 1.0:
        raise SchemaViolation(f"pct must be in [0, 1], got {p['pct']!r}")
    _check_str("family", p["family"], allow_empty=True)
    return p


def publish(payload: dict, cfg: Config = DEFAULT) -> dict:
    """Validate a payload at publish time; returns the normalised payload.

    The bus builder calls this for every signal it emits. Callers that
    build signals by hand (tests, future agents) must go through here:
    anything the schema does not name is rejected before it reaches the
    bus, and no raw telemetry ever rides a signal.
    """
    return validate_payload(payload, cfg)


# ---------------------------------------------------------------------------
# Ancestry (B6)
# ---------------------------------------------------------------------------

def ancestry(root_evidence_ids, parent_ancestries=()) -> frozenset:
    """Ancestry of a finding: its root ids plus its parents' ancestry."""
    out = set(root_evidence_ids)
    for pa in parent_ancestries:
        out |= set(pa)
    return frozenset(out)


def overlap_ratio(anc_a, anc_b) -> float:
    """Jaccard overlap of two ancestries; 1.0 = same roots, 0.0 = disjoint."""
    a, b = set(anc_a), set(anc_b)
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def discounted_joint(p_inc_given_fa: float, p_fb_given_not_fa: float,
                     overlap: float) -> float:
    """ADR-0024 discount: P(Incident|FA,FB) = P(Incident|FA)
    + (1-OverlapRatio) * P(FB|not FA). Identical roots (overlap 1) score
    as one observation; disjoint roots (overlap 0) add the full second
    term. Inputs are probabilities in [0, 1]; output is clipped to [0, 1].
    """
    if not 0.0 <= p_inc_given_fa <= 1.0 \
            or not 0.0 <= p_fb_given_not_fa <= 1.0 \
            or not 0.0 <= overlap <= 1.0:
        raise ValueError("discounted_joint inputs must be in [0, 1]")
    return min(1.0, max(0.0, p_inc_given_fa
                         + (1.0 - overlap) * p_fb_given_not_fa))


def corroborate_disjoint(anc_a, anc_b) -> bool:
    """Two findings corroborate only if their ancestries are disjoint."""
    return not (set(anc_a) & set(anc_b))


# ---------------------------------------------------------------------------
# Typed governed ledger (B7)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LedgerRecord:
    record_id: str
    record_type: str  # observation | hypothesis | decision | approval
    origin: str  # e.g. "bus", "triage-llm", "code-gate"
    author: str  # "code:<component>" for code, "llm:<model>" for LLM
    version: str
    confidence: float
    evidence_refs: tuple
    expiry_day: object  # int or None (None = permanent)
    payload: str = ""  # short code string, never raw telemetry


class Ledger:
    """Append-only typed record store (Mooney governance over the bus).

    Only code writes decision/approval records: append_decision /
    append_approval reject any author that is not "code:*". LLM output
    is a hypothesis record: it can never lower a code score, close a
    case, or authorise a SOAR action, because no consumer of the ledger
    treats a hypothesis as a decision. quarantine() marks a record and
    rolls back everything derived from it (transitive parents/refs).
    """

    def __init__(self):
        self.records: list[LedgerRecord] = []
        self._by_id: dict[str, LedgerRecord] = {}
        self.quarantined: set[str] = set()
        self.rolled_back: set[str] = set()

    def append(self, record: LedgerRecord) -> LedgerRecord:
        if record.record_type not in RECORD_TYPES:
            raise ValueError(f"unknown record type {record.record_type!r}")
        if record.record_type in ("decision", "approval") \
                and not record.author.startswith("code:"):
            raise ValueError(
                f"only code may write {record.record_type} records; "
                f"author {record.author!r} is not code")
        if record.record_id in self._by_id:
            raise ValueError(f"duplicate record id {record.record_id!r}")
        if not 0.0 <= record.confidence <= 1.0:
            raise ValueError("confidence must be in [0, 1]")
        self.records.append(record)
        self._by_id[record.record_id] = record
        return record

    def consumers(self, record_id: str) -> set[str]:
        """Every record derived from record_id (transitive, via parents
        recorded in evidence_refs of the form "derived:<id>")."""
        derived: set[str] = set()
        frontier = {record_id}
        while frontier:
            nxt = set()
            for r in self.records:
                refs = {e[8:] for e in r.evidence_refs
                        if e.startswith("derived:")}
                if refs & frontier and r.record_id not in derived:
                    derived.add(r.record_id)
                    nxt.add(r.record_id)
            frontier = nxt  # newly found records seed the next layer
        return derived

    def quarantine(self, record_id: str) -> dict:
        """Quarantine a poisoned/wrong record and roll back everything
        derived from it. Returns the quarantine receipt: the record, the
        rolled-back set, and the consumer trace."""
        if record_id not in self._by_id:
            raise ValueError(f"unknown record {record_id!r}")
        derived = self.consumers(record_id)
        self.quarantined.add(record_id)
        self.rolled_back |= derived
        return {"quarantined": record_id, "rolled_back": sorted(derived),
                "consumer_trace": sorted(derived),
                "n_rolled_back": len(derived)}

    def active(self) -> list[LedgerRecord]:
        """Records still in force: not quarantined, not rolled back."""
        return [r for r in self.records
                if r.record_id not in self.quarantined
                and r.record_id not in self.rolled_back]


# ---------------------------------------------------------------------------
# Alert threads + meta-alert fusion (B8)
# ---------------------------------------------------------------------------

@dataclass
class Thread:
    thread_id: str
    entity: str
    component_cases: tuple  # "user:day" keys, never destroyed by fusion
    last_day: int
    tactics: frozenset
    channels: frozenset


def _jaccard(a, b) -> float:
    a, b = set(a), set(b)
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def thread_similarity(case_day, case_tactics, case_channels,
                      thread: Thread) -> float:
    """Feature similarity normalised by expectation of similarity
    (Valdes & Skinner). Features: temporal proximity (expectation 0.5),
    shared tactics (0.7), shared channels (0.7). Entity is a gate, not
    a feature: different entities never fuse. Overall is the
    expectation-weighted mean of the feature similarities.
    """
    gap_days = case_day - thread.last_day
    temporal_sim = max(0.0, 1.0 - gap_days / 30.0)
    tactics_sim = _jaccard(case_tactics, thread.tactics)
    channels_sim = _jaccard(case_channels, thread.channels)
    num = (0.5 * temporal_sim + 0.7 * tactics_sim + 0.7 * channels_sim)
    return num / 1.9


def fuse_case(threads: list[Thread], entity: str, case_key: str, day: int,
              tactics, channels, threshold: float = BUS_FUSION_THRESHOLD,
              _counter: dict | None = None) -> tuple:
    """Fuse a case into the most similar open thread for the entity, or
    start a new thread. Returns (thread_id, updated thread list).
    Deterministic: ties break by thread_id order. _counter is an
    internal per-entity thread counter carried by the caller.
    """
    counter = _counter if _counter is not None else {}
    best = None
    best_sim = -1.0
    for t in sorted(threads, key=lambda x: x.thread_id):
        if t.entity != entity:
            continue
        sim = thread_similarity(day, tactics, channels, t)
        if sim > best_sim:
            best, best_sim = t, sim
    if best is not None and best_sim >= threshold:
        idx = next(i for i, t in enumerate(threads) if t is best)
        merged = Thread(
            thread_id=best.thread_id, entity=entity,
            component_cases=tuple(sorted(set(best.component_cases)
                                         | {case_key})),
            last_day=max(best.last_day, day),
            tactics=frozenset(set(best.tactics) | set(tactics)),
            channels=frozenset(set(best.channels) | set(channels)))
        out = list(threads)
        out[idx] = merged
        return best.thread_id, out
    n = counter.get(entity, 0) + 1
    counter[entity] = n
    tid = f"thread:{entity}:{n}"
    new = Thread(thread_id=tid, entity=entity, component_cases=(case_key,),
                 last_day=day, tactics=frozenset(tactics),
                 channels=frozenset(channels))
    return tid, threads + [new]


# ---------------------------------------------------------------------------
# Three-valued reporting + source health (B9)
# ---------------------------------------------------------------------------

def source_health_for_day(rec, gap, outage_day: int) -> dict:
    """source_health per channel per day, its own field, separate from
    truth. logging is "unknown" when the entity shipped no logs that day
    (vol_log_events == 0), "degraded" when the gap is fleet-suppressed
    or the day is the collector outage day; every other channel is
    "healthy" in v8 because the harness carries no per-channel volume
    field to observe silence on, which is a stated limitation, not a
    claim that those channels were observed.
    """
    health = {ch: "healthy" for ch in CHANNELS}
    if rec.day == outage_day:
        return {ch: "degraded" for ch in CHANNELS}
    if gap is not None and gap.suppressed:
        health["logging"] = "degraded"
    elif rec.vol_log_events == 0:
        health["logging"] = "unknown"
    return health


def channel_report(findings, health: dict, cfg: Config = DEFAULT) -> dict:
    """Per-channel per-day report: true / false / unknown (B9).

    true: a finding fired on the channel (pct >= min_pct). unknown: the
    channel was not observed (source_health unknown/degraded) and no
    finding fired. false: the channel was observed and the pattern did
    not fire. Silence is UNKNOWN, never benign: no agent emits "false"
    for a channel it did not observe.
    """
    fired = {f.channel for f in findings if f.pct >= cfg.min_pct}
    report = {}
    for ch in CHANNELS:
        if ch in fired:
            report[ch] = "true"
        elif health.get(ch, "healthy") in ("unknown", "degraded"):
            report[ch] = "unknown"
        else:
            report[ch] = "false"
    return report


# ---------------------------------------------------------------------------
# Bus construction
# ---------------------------------------------------------------------------

@dataclass
class _Draft:
    payload: dict
    parent_drafts: list = field(default_factory=list)
    status: str = "valid"  # build-time only; "invalid" for bad RETRACTs


@dataclass(frozen=True)
class Bus:
    signals: tuple
    source_health: dict  # (user, day) -> {channel: health}
    ledger: object  # Ledger (typed record store, B7)
    threads: tuple  # Thread objects (B8)
    flood: dict  # (agent, entity, day) -> {"count", "damped_weight"}
    config_version: str

    def by_seq(self, seq: int) -> Signal:
        return self.signals[seq]

    def retracted_seqs(self) -> set:
        """Seqs removed by a VALID retraction (invalid ones ignored)."""
        out = set()
        for s in self.signals:
            if s.kind == "RETRACT" and s.status == "valid":
                out |= set(s.parents)
        return out

    def hash(self) -> str:
        blob = json.dumps([list(s.sort_key()) + [s.seq, s.confidence,
                          list(s.parents), s.status, s.thread_id]
                           for s in self.signals], sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()


def _payload_for_finding(f, cfg: Config) -> dict:
    return {
        "day": f.day, "sender_agent": f.tactic, "entity": f.user_id,
        "tactic": f.tactic, "sub": f.sub_technique,
        "finding_ids": (finding_id(f),), "kind": "CORROBORATE",
        "claim": f.detector_id, "confidence": f.pct,
        "parents": (), "source_channel": f.channel,
        "finding_type": f.family, "producer_detector": f.detector_id,
        "producer_version": cfg.version,
        "root_evidence_ids": tuple(f.evidence_ids),
        "parent_finding_ids": (), "registry_ref": "", "thread_id": "",
        "weight": f.weight, "pct": f.pct, "family": f.family,
        "gap_score": 0.0,
    }


def _gap_finding_id(user: str, day: int) -> str:
    return f"{user}:{day}:{GAP_DETECTOR_ID}:logging"


def _payload_for_gap(gap, cfg: Config) -> dict:
    fid = _gap_finding_id(gap.user_id, gap.day)
    return {
        "day": gap.day, "sender_agent": GAP_AGENT, "entity": gap.user_id,
        "tactic": GAP_AGENT, "sub": "",
        "finding_ids": (fid,), "kind": "CORROBORATE",
        "claim": GAP_DETECTOR_ID,
        "confidence": min(1.0, gap.score / 100.0),
        "parents": (), "source_channel": "logging",
        "finding_type": "LOGGING", "producer_detector": GAP_DETECTOR_ID,
        "producer_version": cfg.version,
        # Root evidence is the entity-day log-volume record, id'd by
        # user:day. The bus carries the id, never the record.
        "root_evidence_ids": (f"ev_gap:{gap.user_id}:{gap.day}",),
        "parent_finding_ids": (), "registry_ref": "", "thread_id": "",
        "weight": 0.0, "pct": 1.0, "family": "LOGGING",
        "gap_score": gap.score,
    }


def compute_flood(signals, cfg: Config = DEFAULT) -> dict:
    """Sender rate-limit audit (2.5): CORROBORATE count per (agent,
    entity, day); groups over cfg.bus_flood_limit are recorded FLOOD
    with damped weight limit/count. Recorded, never silently applied."""
    counts: dict = defaultdict(int)
    for s in signals:
        if s.kind == "CORROBORATE":
            counts[(s.sender_agent, s.entity, s.day)] += 1
    flood = {}
    for k in sorted(counts):
        if counts[k] > cfg.bus_flood_limit:
            flood[k] = {"count": counts[k],
                        "damped_weight": cfg.bus_flood_limit / counts[k],
                        "excess": counts[k] - cfg.bus_flood_limit}
    return flood


def build_bus(run: dict, records, cfg: Config = DEFAULT,
              retract_specs: list | None = None) -> Bus:
    """Build the bus from a score_all run. Pure function of (run, records,
    cfg): same inputs give the identical bus, byte for byte.

    Emits, in construction order: one CORROBORATE per finding, one
    CORROBORATE per qualifying gap (score >= bar, not fleet-suppressed,
    gap exception on), one WATCH per Credential Access finding that
    qualifies as a leg-1 signal, one ESCALATE + RESPONSE_REQUEST +
    GATE_DECISION per surfaced case. RETRACTs only from retract_specs
    (the v7 world has no registry retraction events, so none on real
    worlds). WATCH hits link back: a leg-2 CORROBORATE inside the watch
    window gains the WATCH as a parent.
    """
    from .generate import COLLECTOR_OUTAGE_DAY
    findings_by_key = run["findings_by_key"]
    gap_by_key = run.get("gap_by_key", {})
    cases = run["cases"]
    records_by_key = {(r.user_id, r.day): r for r in records}
    drafts: list[_Draft] = []
    corroborate_draft: dict[str, _Draft] = {}

    def _add(payload, parents=()):
        d = _Draft(payload=publish(payload, cfg),
                   parent_drafts=list(parents))
        drafts.append(d)
        return d

    # 1. CORROBORATE per finding, sorted construction order.
    for (user, day) in sorted(findings_by_key):
        for f in sorted(findings_by_key[(user, day)],
                        key=lambda x: (x.detector_id, x.tactic,
                                       x.sub_technique)):
            d = _add(_payload_for_finding(f, cfg))
            corroborate_draft[finding_id(f)] = d
    # 2. Gap CORROBORATEs (publish rule mirrors the build_cases gap leg).
    for (user, day) in sorted(gap_by_key):
        g = gap_by_key[(user, day)]
        if g.score >= cfg.gap_surface_bar and not g.suppressed \
                and cfg.gap_exception:
            d = _add(_payload_for_gap(g, cfg))
            corroborate_draft[_gap_finding_id(user, day)] = d
    # 3. WATCH per leg-1 Credential Access finding.
    watch_drafts = []
    for (user, day) in sorted(findings_by_key):
        for f in sorted(findings_by_key[(user, day)],
                        key=lambda x: (x.detector_id, x.tactic,
                                       x.sub_technique)):
            if f.tactic != LEG1_TACTIC or f.pct < cfg.channel_min_pct \
                    or f.channel in NON_CORROBORATING:
                continue
            fid = finding_id(f)
            payload = {
                "day": day, "sender_agent": LEG1_TACTIC, "entity": user,
                "tactic": LEG1_TACTIC, "sub": "",
                "finding_ids": (fid,), "kind": "WATCH", "claim": WATCH_CLAIM,
                "confidence": f.pct, "parents": (),
                "source_channel": f.channel, "finding_type": "watch",
                "producer_detector": f.detector_id,
                "producer_version": cfg.version,
                "root_evidence_ids": tuple(f.evidence_ids),
                "parent_finding_ids": (fid,), "registry_ref": "",
                "thread_id": "", "weight": 0.0, "pct": f.pct,
                "family": f.family, "gap_score": 0.0,
            }
            w = _add(payload, parents=(corroborate_draft[fid],))
            watch_drafts.append((w, user, day, fid))
    # 3b. WATCH hits: a leg-2 finding inside the window gains the WATCH
    # as a parent (and the WATCH's finding as a parent finding).
    for w, user, wday, wfid in watch_drafts:
        for (u2, d2) in sorted(findings_by_key):
            if u2 != user or not (wday < d2 <= wday + BUS_TTL_DAYS["WATCH"]):
                continue
            for f in findings_by_key[(u2, d2)]:
                if f.tactic in LEG2_TACTICS \
                        and f.pct >= cfg.channel_min_pct \
                        and f.channel not in NON_CORROBORATING:
                    d = corroborate_draft[finding_id(f)]
                    if w not in d.parent_drafts:
                        d.parent_drafts.append(w)
                    pf = d.payload["parent_finding_ids"]
                    if wfid not in pf:
                        d.payload["parent_finding_ids"] = tuple(
                            sorted(set(pf) | {wfid}))
    # 4. Threads (B8) from surfaced cases, in case order.
    threads: list[Thread] = []
    counter: dict = {}
    case_thread: dict = {}
    for c in cases:
        key = f"{c.user_id}:{c.day}"
        tid, threads = fuse_case(
            threads, c.user_id, key, c.day, c.tactics, c.channels,
            threshold=cfg.bus_fusion_threshold, _counter=counter)
        case_thread[key] = tid
    # 5. ESCALATE + RESPONSE_REQUEST + GATE_DECISION per surfaced case.
    for c in cases:
        key = f"{c.user_id}:{c.day}"
        tid = case_thread[key]
        window_fids = {finding_id(f) for f in c.window
                       if f.pct >= cfg.min_pct}
        window_roots = {e for f in c.window if f.pct >= cfg.min_pct
                        for e in f.evidence_ids}
        if c.gap_score >= cfg.gap_surface_bar:
            window_fids.add(_gap_finding_id(c.user_id, c.day))
            window_roots.add(f"ev_gap:{c.user_id}:{c.day}")
        window_fids = tuple(sorted(window_fids))
        window_roots = tuple(sorted(window_roots))
        window_parents = [corroborate_draft[fid] for fid in window_fids
                          if fid in corroborate_draft]
        # Sender is the agent behind the strongest finding in the window
        # (highest pct, ties by ATT&CK order); a gap-only case escalates
        # from the LOGGING channel's owner, Stealth.
        if c.window:
            top = sorted(
                c.window,
                key=lambda f: (-f.pct,
                               TACTIC_NAMES.index(f.tactic)
                               if f.tactic in TACTIC_NAMES else 99,
                               f.detector_id))[0]
            tactic = top.tactic
        else:
            tactic = GAP_AGENT
        conf = min((f.pct for f in c.window if f.pct >= cfg.min_pct),
                   default=0.0)
        esc = _add({
            "day": c.day, "sender_agent": tactic, "entity": c.user_id,
            "tactic": tactic, "sub": "", "finding_ids": window_fids,
            "kind": "ESCALATE", "claim": ESCALATE_CLAIM,
            "confidence": conf, "parents": (),
            "source_channel": "", "finding_type": "escalation",
            "producer_detector": "bus", "producer_version": cfg.version,
            "root_evidence_ids": window_roots,
            "parent_finding_ids": window_fids, "registry_ref": "",
            "thread_id": tid, "weight": 0.0, "pct": conf,
            "family": "", "gap_score": 0.0,
        }, parents=window_parents)
        req = _add({
            "day": c.day, "sender_agent": tactic, "entity": c.user_id,
            "tactic": tactic, "sub": "", "finding_ids": window_fids,
            "kind": "RESPONSE_REQUEST", "claim": REQUEST_CLAIM,
            "confidence": conf, "parents": (),
            "source_channel": "", "finding_type": "response-request",
            "producer_detector": "bus", "producer_version": cfg.version,
            "root_evidence_ids": window_roots,
            "parent_finding_ids": window_fids, "registry_ref": "",
            "thread_id": tid, "weight": 0.0, "pct": conf,
            "family": "", "gap_score": 0.0,
        }, parents=(esc,))
        _add({
            "day": c.day, "sender_agent": tactic, "entity": c.user_id,
            "tactic": tactic, "sub": "", "finding_ids": window_fids,
            "kind": "GATE_DECISION", "claim": f"gate:{GATE_DECISION_CODE}",
            "confidence": 1.0, "parents": (),
            "source_channel": "", "finding_type": "gate-decision",
            "producer_detector": "bus", "producer_version": cfg.version,
            "root_evidence_ids": window_roots,
            "parent_finding_ids": window_fids, "registry_ref": "",
            "thread_id": tid, "weight": 0.0, "pct": 1.0,
            "family": "", "gap_score": 0.0,
        }, parents=(req,))
    # 6. RETRACTs from retract_specs only (none on real worlds).
    for spec in (retract_specs or []):
        target = corroborate_draft.get(spec["finding_id"])
        if target is None:
            raise ValueError(f"retract target not on bus: "
                             f"{spec['finding_id']!r}")
        ref = spec.get("registry_ref", "")
        status = "valid" if ref else "invalid"
        payload = {
            "day": spec.get("day", target.payload["day"]),
            "sender_agent": spec.get("sender_agent", target.payload["sender_agent"]),
            "entity": target.payload["entity"],
            "tactic": "", "sub": "",
            "finding_ids": (spec["finding_id"],), "kind": "RETRACT",
            "claim": "retract", "confidence": 1.0, "parents": (),
            "source_channel": "", "finding_type": "retraction",
            "producer_detector": "bus", "producer_version": cfg.version,
            "root_evidence_ids": target.payload["root_evidence_ids"],
            "parent_finding_ids": (spec["finding_id"],),
            "registry_ref": ref, "thread_id": "", "weight": 0.0,
            "pct": 0.0, "family": "", "gap_score": 0.0,
        }
        d = _Draft(payload=publish(payload, cfg),
                   parent_drafts=[target])
        # Status rides on the draft, not the payload: an invalid RETRACT
        # is still a published record (it must be counted in the audit),
        # it is just ignored by the fold.
        d.status = status
        drafts.append(d)
    # Finalize: deterministic sort, seq assignment, parent resolution.
    order = sorted(range(len(drafts)),
                   key=lambda i: (
                       drafts[i].payload["day"],
                       drafts[i].payload["entity"],
                       drafts[i].payload["sender_agent"],
                       drafts[i].payload["sub"],
                       drafts[i].payload["kind"],
                       drafts[i].payload["claim"],
                       drafts[i].payload["finding_ids"]))
    pos_of = {id(d): i for i, d in enumerate(drafts)}
    seq_of = {old: new for new, old in enumerate(order)}
    signals = []
    for new_seq, old in enumerate(order):
        d = drafts[old]
        p = d.payload
        ttl = BUS_TTL_DAYS[p["kind"]]
        signals.append(Signal(
            seq=new_seq, day=p["day"], sender_agent=p["sender_agent"],
            entity=p["entity"], tactic=p["tactic"], sub=p["sub"],
            finding_ids=tuple(p["finding_ids"]), kind=p["kind"],
            claim=p["claim"], confidence=p["confidence"], ttl_days=ttl,
            parents=tuple(sorted(seq_of[pos_of[id(pd)]]
                                 for pd in d.parent_drafts)),
            source_channel=p["source_channel"],
            finding_type=p["finding_type"],
            producer_detector=p["producer_detector"],
            producer_version=p["producer_version"],
            root_evidence_ids=tuple(p["root_evidence_ids"]),
            parent_finding_ids=tuple(p["parent_finding_ids"]),
            expiry_day=(p["day"] + ttl) if ttl is not None else None,
            registry_ref=p["registry_ref"], thread_id=p["thread_id"],
            status=d.status,
            weight=p["weight"], pct=p["pct"], family=p["family"],
            gap_score=p["gap_score"]))
    # Flood audit: CORROBORATE count per (agent, entity, day).
    flood = compute_flood(signals, cfg)
    # Source health per entity-day in the test window (B9).
    source_health = {}
    for rec in records:
        if rec.day < cfg.train_days:
            continue
        source_health[(rec.user_id, rec.day)] = source_health_for_day(
            rec, gap_by_key.get((rec.user_id, rec.day)),
            COLLECTOR_OUTAGE_DAY)
    # Ledger (B7): one observation per signal + one decision per gate
    # decision + one source-health observation per entity-day.
    ledger = Ledger()
    for s in signals:
        ledger.append(LedgerRecord(
            record_id=f"obs:{s.seq}", record_type="observation",
            origin="bus", author=f"code:{s.sender_agent}",
            version=cfg.version, confidence=s.confidence,
            evidence_refs=tuple(s.root_evidence_ids),
            expiry_day=s.expiry_day,
            payload=f"{s.kind}:{s.claim}"))
    for s in signals:
        if s.kind == "GATE_DECISION":
            ledger.append(LedgerRecord(
                record_id=f"dec:{s.seq}", record_type="decision",
                origin="code-gate", author="code:gate",
                version=cfg.version, confidence=1.0,
                evidence_refs=tuple(s.root_evidence_ids),
                expiry_day=None, payload=s.claim))
    for (user, day) in sorted(source_health):
        ledger.append(LedgerRecord(
            record_id=f"health:{user}:{day}", record_type="observation",
            origin="gap-model", author="code:gap-model",
            version=cfg.version, confidence=1.0,
            evidence_refs=(f"ev_gap:{user}:{day}",),
            expiry_day=day + 1,
            payload="source_health:" + ",".join(
                f"{ch}={h}" for ch, h in sorted(
                    source_health[(user, day)].items()))))
    return Bus(signals=tuple(signals), source_health=source_health,
               ledger=ledger, threads=tuple(threads), flood=flood,
               config_version=cfg.version)


# ---------------------------------------------------------------------------
# Risk fold over the bus (comms-spec 2.6)
# ---------------------------------------------------------------------------

def _fold_signals(signals, user: str, day: int, cfg: Config,
                  retracted: set, flood_weights: dict,
                  apply_damping: bool):
    """Fold over one entity's pre-filtered CORROBORATE signals. Shared
    by bus_fold and migration_check (which indexes once per entity)."""
    per_pack: dict[str, float] = defaultdict(float)
    families, tactics, channels = set(), set(), set()
    gap_points = 0.0
    seen_fids: set[str] = set()
    for s in signals:
        if s.kind != "CORROBORATE" or s.status != "valid":
            continue
        if s.seq in retracted:
            continue
        if s.day > day:
            continue
        if s.ttl_days is not None and day - s.day >= s.ttl_days:
            continue  # expired
        if s.day < day - 1:
            continue  # outside the 2-day window the v7 fold reads
        fids = [fid for fid in s.finding_ids if fid not in seen_fids]
        if not fids:
            continue  # re-broadcast of an already-counted finding
        seen_fids.update(fids)
        if s.producer_detector == GAP_DETECTOR_ID:
            if s.day == day:
                gap_points = min(
                    GAP_POINTS_CAP, s.gap_score * GAP_POINTS_PER_SCORE)
                channels.add("logging")
            continue
        if s.pct < cfg.min_pct:
            continue
        age_h = max(0, (day - s.day)) * 24.0
        decay = 0.5 ** (age_h / cfg.half_life_h)
        w = flood_weights.get((s.sender_agent, s.day), 1.0) \
            if apply_damping else 1.0
        points = (s.weight * 10 * (s.pct - cfg.min_pct)
                  / (1 - cfg.min_pct) * decay * w)
        per_pack[s.producer_detector] = min(
            cfg.pack_cap, per_pack[s.producer_detector] + points)
        families.add(s.family)
        if s.source_channel and s.source_channel not in NON_CORROBORATING \
                and s.pct >= cfg.channel_min_pct:
            channels.add(s.source_channel)
        if s.pct >= 0.99:
            tactics.add(s.tactic)
    score = sum(per_pack.values())
    if len(tactics) >= cfg.multi_tactic_min:
        score *= cfg.multi_tactic_bonus
    score += gap_points
    return score, families, tactics, channels


def bus_fold(bus: Bus, user: str, day: int, cfg: Config = DEFAULT,
             apply_damping: bool = False):
    """Per-entity risk at day D as a deterministic fold over the bus.

    Mirrors risk.entity_risk plus the build_cases gap leg, field for
    field: 2-day window (non-expired CORROBORATE: day - sig.day < ttl),
    pct >= min_pct filter, decay half-life, per-detector pack cap,
    multi-tactic bonus, gap leg only for same-day gap signals. A signal
    is counted once per finding_id: a re-broadcast citing the same ids
    adds zero. Retracted signals (valid RETRACT) and invalid signals
    are skipped. apply_damping=False is the shipped fold (D4: damping
    would move v7 numbers on 3 entity-days); True is the measurable
    opt-in for the flood experiment, never the default.
    Returns (score, families, tactics, channels).
    """
    flood_weights = {}
    if apply_damping:
        for (agent, entity, d), info in bus.flood.items():
            if entity == user:
                flood_weights[(agent, d)] = info["damped_weight"]
    signals = [s for s in bus.signals if s.entity == user]
    return _fold_signals(signals, user, day, cfg, bus.retracted_seqs(),
                         flood_weights, apply_damping)


def v7_risk(user: str, day: int, by_user_findings, gap_by_key,
            cfg: Config = DEFAULT):
    """Reference v7 risk for one entity-day (entity_risk + gap leg),
    computed the way build_cases does, for the migration check.
    by_user_findings is the entity's full finding list."""
    from .risk import entity_risk
    window = [f for f in by_user_findings if day - 1 <= f.day <= day]
    score, families, tactics, channels = entity_risk(window, day, cfg)
    g = gap_by_key.get((user, day))
    if g is not None and cfg.gap_exception and not g.suppressed \
            and g.score >= cfg.gap_surface_bar:
        score += min(GAP_POINTS_CAP, g.score * GAP_POINTS_PER_SCORE)
        channels = set(channels) | {"logging"}
    return score, families, tactics, channels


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

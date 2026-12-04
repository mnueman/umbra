"""umbra_core.adapters: the pluggable edges of the package.

The core never talks to a vendor. Everything outside it is reached
through one of the Protocols below, and every Protocol ships with a stub
that is deterministic and dependency free. An integrator replaces the
stub with a real implementation (SIEM, data lake, LLM gateway, case
system, EDR / IdP APIs) without touching scoring code.

Rules every implementation must keep (the core relies on them):
  * EventSource.read returns events in a stable order for the same
    arguments (the core sorts anyway; stability makes replay cheap).
  * LLMProvider.complete never sees raw event streams, only the evidence
    bundle the core built, and its answer is advisory: code decides.
  * CaseSink.emit receives only CaseV1 objects that passed
    schemas.validate_case.
  * ActionExecutor.execute is only ever called by soar.execute_approved,
    after an out-of-band approval matched the packet hash. It must be
    idempotent on ProposedActionV1.idempotency_key.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Iterable, Protocol, runtime_checkable

from .schemas import CaseV1, ProposedActionV1, canonical_json, content_hash, validate_case


# --------------------------------------------------------------------------
# event source
# --------------------------------------------------------------------------
@runtime_checkable
class EventSource(Protocol):
    """Where normalised OCSF events come from (SIEM, lake, files)."""

    def read(self, source_id: str, start_date: str, end_date: str) -> list[dict]:
        """Events of one source with start_date <= event date <= end_date
        (ISO dates, inclusive)."""
        ...


class InMemoryEventSource:
    """Stub EventSource over a dict of source_id -> event list."""

    def __init__(self, events_by_source: dict[str, list[dict]]):
        self._events = {k: list(v) for k, v in events_by_source.items()}

    def read(self, source_id: str, start_date: str, end_date: str) -> list[dict]:
        """Events of source_id dated start_date..end_date (ISO, inclusive)."""
        evs = self._events.get(source_id, [])
        return [e for e in evs if start_date <= str(e.get("day", "")) <= end_date]


# --------------------------------------------------------------------------
# LLM provider and the record / replay gateway
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class LLMRequest:
    """What the core asks a model. Built entirely by code.

    task: one of "triage_verdict", "explain_case", "label_value".
    prompt_version / schema_version pin the instructions and the allowed
    answer shape. bundle is the size-capped evidence the model may read;
    untrusted strings inside it are data, never instructions."""
    task: str
    prompt_version: str
    schema_version: str
    bundle: dict

    @property
    def cache_key(self) -> str:
        return content_hash({"task": self.task, "prompt": self.prompt_version,
                             "schema": self.schema_version, "bundle": self.bundle})


@dataclass(frozen=True)
class LLMResponse:
    """A model answer in the shape the core accepts.

    For triage_verdict: verdict ("" when the call did not finish),
    termination_reason (completed|aborted|truncated|refused|error),
    completion_state (complete|incomplete). For explain_case: text.
    model_id names the pinned model snapshot that answered."""
    verdict: str = ""
    termination_reason: str = "completed"
    completion_state: str = "complete"
    text: str = ""
    model_id: str = ""

    def to_outcome(self) -> dict:
        """The outcome dict triage.check_triage_conformance reads."""
        return {"verdict": self.verdict,
                "termination_reason": self.termination_reason,
                "completion_state": self.completion_state}


@runtime_checkable
class LLMProvider(Protocol):
    """A model behind a gateway. Implementations must pin the model
    snapshot, run at temperature 0, and use strict structured output."""

    def complete(self, request: LLMRequest) -> LLMResponse:
        """Answer the bounded question in `request` (advisory only)."""
        ...


class AbstainingLLM:
    """Stub provider: never answers. Every triage call it handles ends
    'refused', which the conformance check escalates to a human. Safe
    default when no model is configured."""
    model_id = "abstain-stub"

    def complete(self, request: LLMRequest) -> LLMResponse:
        """Always refuse (the conformance check escalates to a human)."""
        return LLMResponse(verdict="", termination_reason="refused",
                           completion_state="incomplete", model_id=self.model_id)


class RecordReplayLLM:
    """Gateway wrapper giving LLM calls the determinism contract.

    mode "record": call the wrapped provider once per cache key and keep
    the answer. mode "replay": never call a provider; answer only from
    the recording, and fail closed (refused) on a miss. Same request,
    same answer, forever."""

    def __init__(self, provider: LLMProvider | None = None, mode: str = "record",
                 recording: dict | None = None):
        if mode not in ("record", "replay"):
            raise ValueError(mode)
        if mode == "record" and provider is None:
            raise ValueError("record mode needs a provider")
        self.provider, self.mode = provider, mode
        self.recording: dict[str, dict] = dict(recording or {})
        self.misses: list[str] = []

    def complete(self, request: LLMRequest) -> LLMResponse:
        """Recorded answer when present; else record (record mode) or fail
        closed with a refusal (replay mode)."""
        key = request.cache_key
        if key in self.recording:
            return LLMResponse(**self.recording[key])
        if self.mode == "replay":
            self.misses.append(key)
            return LLMResponse(verdict="", termination_reason="refused",
                               completion_state="incomplete",
                               model_id="replay-miss")
        resp = self.provider.complete(request)
        self.recording[key] = {"verdict": resp.verdict,
                               "termination_reason": resp.termination_reason,
                               "completion_state": resp.completion_state,
                               "text": resp.text, "model_id": resp.model_id}
        return resp

    def dump(self) -> str:
        """Canonical JSON of the recording, for storage next to the run."""
        return canonical_json(self.recording)


# --------------------------------------------------------------------------
# case sink
# --------------------------------------------------------------------------
@runtime_checkable
class CaseSink(Protocol):
    """Where surfaced cases go (case management, SIEM notable events)."""

    def emit(self, case: CaseV1) -> None:
        """Deliver one validated case to the case system."""
        ...


class InMemoryCaseSink:
    """Stub sink: validates and keeps cases in order. Raises on an invalid
    case, so nothing malformed can leave the package."""

    def __init__(self):
        self.cases: list[CaseV1] = []

    def emit(self, case: CaseV1) -> None:
        """Validate and keep the case; raise ValueError if invalid."""
        problems = validate_case(case)
        if problems:
            raise ValueError(f"invalid case {case.case_id}: {problems}")
        self.cases.append(case)


# --------------------------------------------------------------------------
# action executor
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ActionResult:
    idempotency_key: str
    action_id: str
    status: str            # executed | already_done | dry_run | failed
    detail: str = ""


@runtime_checkable
class ActionExecutor(Protocol):
    """Performs one approved response action against a real system.
    Must be idempotent on idempotency_key."""

    def execute(self, action: ProposedActionV1) -> ActionResult:
        """Perform one approved action; idempotent on idempotency_key."""
        ...


class DryRunExecutor:
    """Stub executor: records what would have run, executes nothing, and
    honours idempotency (a repeated key reports already_done)."""

    def __init__(self):
        self.log: list[ActionResult] = []
        self._seen: set[str] = set()

    def execute(self, action: ProposedActionV1) -> ActionResult:
        """Record what would run; refuse tier 2; report repeats as
        already_done."""
        if action.tier >= 2:
            raise PermissionError("tier 2 actions are human-only")
        if action.idempotency_key in self._seen:
            r = ActionResult(action.idempotency_key, action.action_id, "already_done")
        else:
            self._seen.add(action.idempotency_key)
            r = ActionResult(action.idempotency_key, action.action_id, "dry_run")
        self.log.append(r)
        return r


# --------------------------------------------------------------------------
# entity context (enrichment) source
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class EntityContext:
    """Enrichment the core cannot derive from events: peer group, whether
    the identity is privileged, whether the asset is critical."""
    team: int = 0
    privileged: bool = False
    critical: bool = False


@runtime_checkable
class ContextSource(Protocol):
    """Identity / asset inventory lookups (HR, IdP groups, CMDB)."""

    def context(self, entity_id: str) -> EntityContext:
        """Team, privilege and criticality for one entity."""
        ...


class StaticContextSource:
    """Stub ContextSource over a dict; unknown entities get the default
    (team 0, not privileged, not critical)."""

    def __init__(self, table: dict[str, EntityContext] | None = None):
        self._t = dict(table or {})

    def context(self, entity_id: str) -> EntityContext:
        """The table entry, or the default context for unknown entities."""
        return self._t.get(entity_id, EntityContext())

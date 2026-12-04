"""umbra_core.response: which playbooks a case gets, and the actions they
propose. Pure functions; nothing here executes anything.

Selection rules are pre-registered (PREREG-v14-ADDENDUM-1 P-PLAYBOOK):
  P0  every surfaced case (Tier 0 only: enrich, snapshot, open case).
  P1  + a Credential Access finding with technique T1003* or T1558*
        on a privileged identity.
  P2  + an Impact finding with technique T1486* or T1490*.
  P3  + the logging (gap) channel AND a finding from the eventlog
        log-clear detector (rule_log_clear; the technique it claims is
        read from the detector registry).
  A benign_explained verdict or an auto-clear pass gets P0 only.

Execution stays in umbra_core.soar (workflow state machine, out-of-band
approval, break-glass). This module only turns (case, verdict) into a
deterministic, de-duplicated list of ProposedActionV1.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Iterable

from .soar import (ACTION_TABLE, PLAYBOOK_VERSION, PLAYBOOKS, gate_allows,
                   idempotency_key)
from .schemas import EntityRef, ProposedActionV1

if TYPE_CHECKING:  # annotations only
    from .detectors import Finding
    from .triage import CompletionRecord

RESPONSE_VERSION = "response-1.0.0"

# Tier 0 triage-support playbook, run for every surfaced case.
P0 = {"name": "Triage support (every surfaced case)",
      "trigger": "any surfaced case",
      "steps": [("enrich_identity", False), ("snapshot_evidence", False),
                ("open_case", False)],
      "timeout_min": 0}

ALL_PLAYBOOKS = {"P0": P0, **PLAYBOOKS}

# Tier 1 steps that run without a per-case gate because the playbook
# trigger itself is the approval (documented in soar.run_auto_steps).
# Listed explicitly so the exemption is visible and testable.
STANDING_PRE_APPROVALS = frozenset({("P2", "isolate_workstation")})

LOG_CLEAR_DETECTOR = "rule_log_clear"


def _log_clear_technique() -> str:
    from .detectors import DETECTORS
    return DETECTORS[LOG_CLEAR_DETECTOR][2]


def select_playbooks(findings: Iterable[Finding], channels: Iterable[str], privileged: bool,
                     verdict: str = "needs_human",
                     auto_clear: str = "not_attempted") -> tuple[str, ...]:
    """Playbook ids for one case, in fixed order (P0 first).

    findings: objects with detector_id, tactic, technique attributes (the
    case's findings, including its risk window). channels: the case's
    corroborating channels. privileged: the entity is a privileged
    identity."""
    if verdict == "benign_explained" or auto_clear == "pass":
        return ("P0",)
    out = ["P0"]
    if privileged and any(f.tactic == "Credential Access"
                          and f.technique.startswith(("T1003", "T1558"))
                          for f in findings):
        out.append("P1")
    if any(f.tactic == "Impact" and f.technique.startswith(("T1486", "T1490"))
           for f in findings):
        out.append("P2")
    lc_tech = _log_clear_technique()
    if "logging" in set(channels) and any(
            f.detector_id == LOG_CLEAR_DETECTOR and f.technique == lc_tech
            for f in findings):
        out.append("P3")
    return tuple(out)


def propose_actions(case_id: str, playbook_ids: Iterable[str], target: EntityRef,
                    verdict: str = "needs_human",
                    auto_clear: str = "not_attempted",
                    completion_record: CompletionRecord | None = None
                    ) -> tuple[ProposedActionV1, ...]:
    """The ordered, de-duplicated actions the selected playbooks propose.

    An action shared by two playbooks (enrich_identity in P0 and P1)
    appears once: the idempotency key (playbook version + case + action
    + target) is the identity. Tier 1 steps carry requires_approval True
    unless they are a STANDING_PRE_APPROVALS entry. blocked is True when
    the provenance gate refuses the action for this verdict."""
    seen: set[str] = set()
    out: list[ProposedActionV1] = []
    tgt = f"{target.kind}:{target.id}"
    for pid in playbook_ids:
        for action_id, gated in ALL_PLAYBOOKS[pid]["steps"]:
            action = ACTION_TABLE[action_id]
            key = idempotency_key(PLAYBOOK_VERSION, case_id, action_id, tgt)
            if key in seen:
                continue
            seen.add(key)
            allowed, why = gate_allows(verdict, auto_clear, action.tier,
                                       completion_record)
            standing = (pid, action_id) in STANDING_PRE_APPROVALS
            if action.tier == 0:
                basis, needs = "tier0", False
            elif standing and not gated:
                basis, needs = "standing_pre_approval", False
            else:
                basis, needs = "out_of_band", True
            out.append(ProposedActionV1(
                action_id=action_id, playbook_id=pid,
                playbook_version=PLAYBOOK_VERSION, tier=action.tier,
                reversible=action.reversible, rollback=action.rollback,
                requires_approval=needs, approval_basis=basis,
                blocked=not allowed, block_reason="" if allowed else why,
                target=target, idempotency_key=key))
    return tuple(out)

"""SOAR skeleton - approval-gated containment (research §D).

Code, not a live workflow engine: no Temporal is installed. The
playbooks are a deterministic pure-Python state machine with the same
shape a Temporal workflow would have (approval-as-signal with timeout,
idempotency keys, out-of-band approval channel), so the real engine can
replace the runner without redesigning the gates.

Design rules enforced here (research §D.1/D.3/D.5):
  * Tiers are a property of the ACTION, not the alert. Tier 0 auto,
    Tier 1 one-click approval, Tier 2 UNAVAILABLE to automation - Tier 2
    actions are absent from the auto table entirely, not merely gated.
  * Every Tier 1 action has a named rollback; a Tier 1 action without a
    rollback cannot be registered (constructor raises).
  * The human gate sits before the irreversible step. Approvals have a
    timeout and a safe default: timeout escalates, never auto-approves.
  * Every action carries an idempotency key
    (playbook version + case id + action + target hash): a retried
    playbook cannot isolate the same host twice.
  * Approval is out-of-band: the approval token is issued by the
    OutOfBandApprovalChannel, and the workflow only ever sees the token
    hash. A compromised playbook cannot approve itself.
  * Provenance rule: a case whose verdict was auto-closed cannot trigger
    any Tier 1/2 action; the gate rejects it and routes to human review.
  * Break-glass (P2 mass-encryption path) needs two-person enable,
    expires, and pages the incident commander the moment it fires.
  * The workflow clock is a logical step counter, never wall-clock, so
    dry-runs and tests are deterministic and replayable.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

APPROVAL_PACKET_VERSION = "approval-packet-v3.0.0"
PLAYBOOK_VERSION = "playbooks-v3.0.0"
# Logical-step timeouts (1 step = 1 minute of wall time in production).
TIMEOUTS_MIN = {"P1": 15, "P2": 5, "P3": 30}
BREAK_GLASS_EXPIRY_MIN = 60

# --- approval packet (research §D.2: 7 fields, fixed shape, no free text)
PACKET_FIELDS = ("what_fired", "corroboration", "entity_context",
                 "blast_radius", "already_done", "alternative", "provenance")


@dataclass
class ApprovalPacket:
    case_id: str
    playbook_id: str
    what_fired: str = ""
    corroboration: str = ""
    entity_context: str = ""
    blast_radius: str = ""
    already_done: str = ""
    alternative: str = ""
    provenance: str = ""
    version: str = APPROVAL_PACKET_VERSION

    def validate(self) -> list[str]:
        """Every field must be present and non-empty: a gate that shows
        the analyst a risk score and an Approve button gets rubber-stamped."""
        return [f for f in PACKET_FIELDS if not getattr(self, f, "").strip()]

    def to_dict(self) -> dict:
        return {"version": self.version, "case_id": self.case_id,
                "playbook_id": self.playbook_id,
                **{f: getattr(self, f) for f in PACKET_FIELDS}}

    def canonical_hash(self) -> str:
        blob = json.dumps(self.to_dict(), sort_keys=True).encode()
        return hashlib.sha256(blob).hexdigest()


def build_packet(case_id: str, playbook_id: str, **fields) -> ApprovalPacket:
    pkt = ApprovalPacket(case_id=case_id, playbook_id=playbook_id, **fields)
    missing = pkt.validate()
    if missing:
        raise ValueError(f"approval packet missing fields: {missing}")
    return pkt


# --- action table ----------------------------------------------------------
@dataclass(frozen=True)
class Action:
    action_id: str
    tier: int  # 0 auto, 1 one-click approval, 2 human-only (not in this table)
    reversible: bool
    rollback: str | None  # action_id of the inverse, None if irreversible
    description: str


def _action(action_id: str, tier: int, reversible: bool, rollback,
            description: str) -> Action:
    if tier == 1 and rollback is None:
        raise ValueError(f"Tier 1 action {action_id} has no rollback - "
                         "cannot be registered")
    if tier == 1 and not reversible:
        raise ValueError(f"Tier 1 action {action_id} is irreversible - "
                         "irreversible actions are Tier 2")
    return Action(action_id, tier, reversible, rollback, description)


# Tier 0 (auto) and Tier 1 (one-click approval). Tier 2 actions are NOT
# here at all: they live only in HUMAN_ONLY_ACTIONS below. Rollback
# actions are Tier 0 entries in the SAME table: a rollback that cannot
# be addressed by id cannot be executed, and Tier 1 registration
# requires the rollback id to resolve here.
ACTION_TABLE: dict[str, Action] = {
    a.action_id: a for a in [
        _action("enrich_identity", 0, True, None, "Enrich identity, privilege, recent auth, peer comparison"),
        _action("snapshot_evidence", 0, True, None, "Snapshot process tree, events, ticket lifetimes (immutable)"),
        _action("open_case", 0, True, None, "Open the case, notify on-call"),
        _action("revoke_sessions", 0, True, "reissue_sessions", "Revoke the user's active sessions/tokens"),
        _action("force_stepup_auth", 0, True, "clear_stepup_auth", "Force step-up auth on next logon"),
        _action("block_ioc_edge", 0, True, "unblock_ioc_edge", "Block a known-bad hash/IP at the edge (allowlisted IOC)"),
        _action("quarantine_phishing_message", 0, True, "release_phishing_message", "Quarantine a single phishing message"),
        _action("mark_telemetry_untrusted", 0, True, None, "Mark the host's telemetry untrusted for the gap window"),
        _action("snapshot_disk_memory", 0, True, None, "Snapshot host disk/memory if EDR supports it"),
        _action("disable_account", 1, True, "enable_account", "Disable the account"),
        _action("isolate_workstation", 1, True, "deisolate_host", "Isolate a workstation host from the network"),
        _action("isolate_server", 1, True, "deisolate_host", "Isolate a server / DC / backup host"),
        # Rollbacks (Tier 0: undoing containment must never need approval).
        _action("reissue_sessions", 0, True, None, "Re-issue sessions"),
        _action("clear_stepup_auth", 0, True, None, "Clear step-up auth requirement"),
        _action("unblock_ioc_edge", 0, True, None, "Remove the edge block"),
        _action("release_phishing_message", 0, True, None, "Release the quarantined message"),
        _action("enable_account", 0, True, None, "Re-enable the account"),
        _action("deisolate_host", 0, True, None, "Remove host isolation"),
    ]}
ROLLBACK_ACTIONS: dict[str, Action] = {
    k: v for k, v in ACTION_TABLE.items()
    if k in ("reissue_sessions", "clear_stepup_auth", "unblock_ioc_edge",
             "release_phishing_message", "enable_account", "deisolate_host")}

# Tier 2: human-only. Deliberately a SEPARATE table: automation cannot
# even address these actions (no action_id lookup in ACTION_TABLE).
HUMAN_ONLY_ACTIONS = {
    "rotate_krbtgt": "KRBTGT rotation (twice, the golden-ticket kill)",
    "reset_krbtgt_password": "Password reset for the krbtgt account",
    "wipe_reimage_host": "Wipe / reimage a host",
    "restore_from_backup": "Restore from backup (wrong snapshot re-infects)",
    "delete_mailbox": "Delete a mailbox or bulk-delete mail",
    "revoke_ca": "Revoke a CA / rotate a root secret",
    "declare_logs_unreliable": "Declare a host's logs forensically unreliable",
    "disable_privileged_account": "Disable a privileged / executive account",
}


# --- playbooks (research §D.4) --------------------------------------------
# steps: (action_id, gate_before) - gate_before=True means the workflow
# stops for approval before this step. timeout_min is the approval window.
PLAYBOOKS = {
    "P1": {"name": "Credential theft, confirmed (T1003.001 / T1558.001)",
           "trigger": "high-confidence Credential Access hit on a privileged identity",
           "steps": [("enrich_identity", False), ("snapshot_evidence", False),
                     ("open_case", False), ("revoke_sessions", False),
                     ("force_stepup_auth", False),
                     ("disable_account", True), ("isolate_workstation", True)],
           "timeout_min": TIMEOUTS_MIN["P1"]},
    "P2": {"name": "Ransomware / mass encryption (T1486 + T1490)",
           "trigger": "mass file-encryption signature on >=1 host, or >=3 hosts in 10 min",
           "steps": [("snapshot_evidence", False), ("enrich_identity", False),
                     ("open_case", False), ("isolate_workstation", False),
                     ("block_ioc_edge", False), ("isolate_server", True)],
           "timeout_min": TIMEOUTS_MIN["P2"]},
    "P3": {"name": "Log clear + telemetry gap (T1685.005 + LOGGING)",
           "trigger": "1102/104 or wevtutil clear followed by a gap",
           "steps": [("mark_telemetry_untrusted", False),
                     ("enrich_identity", False), ("open_case", False),
                     ("revoke_sessions", False), ("snapshot_disk_memory", False),
                     ("isolate_workstation", True)],
           "timeout_min": TIMEOUTS_MIN["P3"]},
}


def idempotency_key(playbook_version: str, case_id: str, action_id: str,
                   target: str) -> str:
    """key = playbook version + case id + action + target hash. A retried
    playbook replays the same key and the second execution is a no-op."""
    raw = f"{playbook_version}|{case_id}|{action_id}|{target}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


# --- provenance gate (research §D.5) ---------------------------------------
def llm_record_may_authorize(completion_record) -> tuple[bool, str]:
    """v8 (Day 4, P7): typed-ledger enforcement (research B7, MITRE
    T1685.007 M1038). An LLM-derived record is a HYPOTHESIS record
    only: it can never authorise a SOAR action on its own. This check
    answers only whether the record itself is clean enough to be a
    basis for anything: it must exist, be intact, show a completed call
    with no conformance violation and no downgrade attempt. True here
    does NOT authorise an action: Tier 1 still needs the out-of-band
    human approval token (run_auto_steps), and gate_allows still
    applies the verdict checks. A missing, incomplete, aborted,
    truncated or downgrading record fails closed: no authorisation
    follows from it, ever."""
    if completion_record is None:
        return False, ("no LLM completion record: an LLM-derived record "
                       "cannot authorise a SOAR action")
    rec = completion_record
    if isinstance(rec, dict):
        get = rec.get
    else:
        get = lambda k, d=None: getattr(rec, k, d)
    if get("termination_reason") != "completed":
        return False, (f"LLM call terminated {get('termination_reason')}: "
                       "no SOAR authorisation follows from it")
    if get("completion_state") != "complete":
        return False, ("LLM call incomplete: no SOAR authorisation "
                       "follows from it")
    if get("violations"):
        return False, (f"LLM call carries conformance violations "
                       f"{get('violations')}: no SOAR authorisation "
                       "follows from it")
    if get("downgrade_attempted"):
        return False, ("LLM verdict attempted to downgrade the code "
                       "score: no SOAR authorisation follows from it")
    return True, ("LLM completion record is clean; authorisation still "
                  "requires the out-of-band human approval token")


def gate_allows(verdict: str, auto_clear: str, tier: int,
                completion_record=None) -> tuple[bool, str]:
    """Tier 1/2 actions are refused when the case verdict was auto-closed:
    a playbook may not consume an auto-closed verdict as if it were human.
    Tier 0 (enrich/preserve/notify) is always allowed: preserving evidence
    must never be blocked by a verdict.
    v8 (Day 4, P7): when a completion_record is supplied, a record that
    fails llm_record_may_authorize also refuses Tier 1/2, even when the
    verdict itself looks fine: no SOAR authorisation follows from an
    LLM-derived record. Callers that pass no record keep the previous
    behaviour (the check only applies when the record is provided)."""
    if tier == 0:
        return True, "tier0 always allowed"
    if auto_clear == "pass" or verdict == "benign_explained":
        return False, ("auto-closed verdict cannot trigger Tier 1/2: "
                       "route to human review")
    if completion_record is not None:
        ok, why = llm_record_may_authorize(completion_record)
        if not ok:
            return False, why
    return True, "allowed"


# --- out-of-band approval channel ------------------------------------------
class OutOfBandApprovalChannel:
    """Stub for the ticketing/chat approval channel the playbook cannot
    write to. The channel issues a token for a packet; the workflow only
    ever holds sha256(token). Approval arrives as a signal carrying the
    token; the workflow verifies the hash. Deterministic: the token is a
    pure function of (channel key, packet hash, action)."""

    def __init__(self, channel_key: str = "oob-channel-key-v3"):
        self.channel_key = channel_key
        self.issued: dict[str, str] = {}  # token_hash -> packet_id

    def request_approval(self, packet: ApprovalPacket, action_id: str) -> str:
        token = hashlib.sha256(
            f"{self.channel_key}|{packet.canonical_hash()}|{action_id}".encode()
        ).hexdigest()
        self.issued[hashlib.sha256(token.encode()).hexdigest()] = packet.case_id
        return token

    def token_hash(self, token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()


# --- deterministic workflow state machine ----------------------------------
@dataclass
class WorkflowInstance:
    playbook_id: str
    case_id: str
    target: str
    state: str = "created"  # created|auto_done|awaiting_approval|approved|
    #                          executing|done|escalated|rejected|expired
    step: int = 0  # logical clock (1 step = 1 minute)
    executed: list = field(default_factory=list)  # [(action_id, idem_key)]
    pending_action: str | None = None
    pending_token_hash: str | None = None
    approval_deadline_step: int | None = None
    history: list = field(default_factory=list)  # [(step, event)]


def _log(wf: WorkflowInstance, event: str):
    wf.history.append((wf.step, event))


def run_auto_steps(wf: WorkflowInstance, verdict: str = "needs_human",
                   auto_clear: str = "not_attempted") -> WorkflowInstance:
    """Execute the playbook's automatic steps, then stop at the first
    gate. A step with gated=False executes automatically: Tier 0 always,
    Tier 1 only under standing pre-approval (P2 workstation isolation:
    the trigger + asset-class lookup IS the pre-approval, recorded in
    history as such) and only when the provenance gate allows it.
    Idempotent: re-running skips already-executed actions by key."""
    pb = PLAYBOOKS[wf.playbook_id]
    for action_id, gated in pb["steps"]:
        action = ACTION_TABLE[action_id]  # KeyError if Tier 2 / unknown
        if gated:
            wf.pending_action = action_id
            wf.state = "awaiting_approval"
            wf.approval_deadline_step = wf.step + pb["timeout_min"]
            _log(wf, f"gate: awaiting approval for {action_id} "
                     f"(deadline step {wf.approval_deadline_step})")
            return wf
        allowed, why = gate_allows(verdict, auto_clear, action.tier)
        if not allowed:
            _log(wf, f"blocked {action_id}: {why}")
            wf.state = "escalated"
            return wf
        key = idempotency_key(PLAYBOOK_VERSION, wf.case_id, action_id, wf.target)
        if any(k == key for _, k in wf.executed):
            _log(wf, f"skip duplicate {action_id} (idempotency key {key})")
            continue
        pre = " (standing pre-approval)" if action.tier == 1 else ""
        wf.executed.append((action_id, key))
        _log(wf, f"executed Tier {action.tier} {action_id} key={key}{pre}")
        wf.step += 1
    wf.state = "auto_done"
    _log(wf, "all auto steps done, no gate in playbook")
    return wf


def signal_approval(wf: WorkflowInstance, token: str,
                    channel: OutOfBandApprovalChannel, approver: str,
                    decision: str) -> WorkflowInstance:
    """Approval-as-signal. The token must hash to the pending token hash;
    anything else is rejected and the workflow stays gated."""
    if wf.state != "awaiting_approval":
        raise ValueError(f"no approval pending (state {wf.state})")
    if channel.token_hash(token) != wf.pending_token_hash:
        _log(wf, f"approval token mismatch from {approver}: rejected")
        raise ValueError("approval token does not match the pending request")
    if decision == "approve":
        wf.state = "approved"
        _log(wf, f"approved by {approver} for {wf.pending_action}")
    elif decision == "deny":
        wf.state = "rejected"
        _log(wf, f"denied by {approver} for {wf.pending_action}")
    else:
        raise ValueError(f"unknown approval decision: {decision}")
    return wf


def execute_approved(wf: WorkflowInstance) -> WorkflowInstance:
    """Execute the single gated Tier 1 action after approval. Tier 2
    actions can never reach this function: they are not in ACTION_TABLE,
    so ACTION_TABLE[...] raises KeyError before anything executes."""
    if wf.state != "approved":
        raise ValueError(f"cannot execute in state {wf.state}")
    action = ACTION_TABLE[wf.pending_action]  # KeyError if Tier 2 / unknown
    if action.tier != 1:
        raise ValueError(f"refusing to execute non-Tier-1 {action.action_id}")
    key = idempotency_key(PLAYBOOK_VERSION, wf.case_id, action.action_id, wf.target)
    if any(k == key for _, k in wf.executed):
        _log(wf, f"skip duplicate {action.action_id} (idempotency key {key})")
    else:
        wf.executed.append((action.action_id, key))
        _log(wf, f"executed Tier 1 {action.action_id} key={key} "
                  f"(rollback: {action.rollback})")
    wf.step += 1
    wf.pending_action = None
    wf.state = "done"
    return wf


def tick(wf: WorkflowInstance) -> WorkflowInstance:
    """Advance the logical clock one step. Awaiting approval past its
    deadline escalates (pages the next analyst / incident commander) -
    the safe default is NEVER auto-approve."""
    wf.step += 1
    if wf.state == "awaiting_approval" and wf.approval_deadline_step is not None \
            and wf.step > wf.approval_deadline_step:
        wf.state = "escalated"
        _log(wf, f"approval timeout at step {wf.step}: escalated to "
                  "incident commander (no auto-approve)")
    return wf


def dry_run(playbook_id: str, case_id: str, target: str,
            verdict: str = "needs_human",
            auto_clear: str = "not_attempted") -> list[dict]:
    """Print what WOULD happen, execute nothing. Returns the plan: every
    step with its tier, whether it would execute automatically, and its
    rollback. Used by the validation harness (research §D.6)."""
    pb = PLAYBOOKS[playbook_id]
    plan = []
    for action_id, gated in pb["steps"]:
        action = ACTION_TABLE[action_id]
        allowed, why = gate_allows(verdict, auto_clear, action.tier)
        plan.append({"action": action_id, "tier": action.tier,
                     "gated": gated, "would_execute": allowed and not gated,
                     "would_gate": gated and allowed,
                     "blocked": not allowed, "block_reason": "" if allowed else why,
                     "rollback": action.rollback,
                     "reversible": action.reversible})
    return plan


# --- break-glass (P2) -------------------------------------------------------
@dataclass
class BreakGlass:
    """Mass-encryption break-glass: isolates all affected workstations
    automatically. Requires TWO named humans to enable, expires after
    60 logical minutes, and pages the incident commander the moment it
    fires. Enablement is itself an auditable event."""
    enabled_by: list = field(default_factory=list)
    enabled_step: int | None = None
    fired: bool = False
    paged_ic: bool = False

    def enable(self, approver: str, step: int):
        if approver in self.enabled_by:
            raise ValueError("same approver cannot enable twice (two-person rule)")
        self.enabled_by.append(approver)
        if len(self.enabled_by) == 2:
            self.enabled_step = step

    @property
    def active(self) -> bool:
        return self.enabled_step is not None and len(self.enabled_by) >= 2

    def fire(self, step: int, n_hosts: int) -> dict:
        if not self.active:
            raise ValueError("break-glass not enabled by two approvers")
        if self.enabled_step is not None and step - self.enabled_step > BREAK_GLASS_EXPIRY_MIN:
            raise ValueError("break-glass expired (60 min)")
        self.fired = True
        self.paged_ic = True  # auto-page the incident commander on fire
        return {"action": "isolate_workstation", "hosts": n_hosts,
                "scope": "workstations only (never servers/DCs)",
                "paged_incident_commander": True}

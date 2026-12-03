"""Tests for the Umbra SOAR skeleton (v3, research §D.5/D.6).

These test the INVARIANTS, not the playbook copy: Tier 2 can never
execute, every Tier 1 action has a rollback, approval timeout escalates
(never auto-approves), idempotency keys make re-execution a no-op, and
an auto-closed verdict cannot trigger Tier 1/2.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from umbra_val.soar import (ACTION_TABLE, HUMAN_ONLY_ACTIONS, PLAYBOOKS,
                            BreakGlass, OutOfBandApprovalChannel,
                            WorkflowInstance, build_packet, dry_run,
                            execute_approved, gate_allows, idempotency_key,
                            run_auto_steps, signal_approval, tick)


def _packet(case_id="case-1", playbook_id="P3"):
    return build_packet(case_id, playbook_id, what_fired="T1685.005 + gap 100",
                        corroboration="rule_log_clear + LOGGING gap>=70",
                        entity_context="u042, privileged, baseline mature",
                        blast_radius="isolating WKST-042: 1 user offline",
                        already_done="sessions revoked, evidence snapshotted",
                        alternative="do nothing for 30 min: attacker keeps access",
                        provenance="human verdict, baseline-v3, playbooks-v3")


def _approved_workflow(playbook_id="P3"):
    wf = WorkflowInstance(playbook_id, "case-1", "host-1")
    wf = run_auto_steps(wf)
    assert wf.state == "awaiting_approval"
    ch = OutOfBandApprovalChannel()
    tok = ch.request_approval(_packet("case-1", playbook_id), wf.pending_action)
    wf.pending_token_hash = ch.token_hash(tok)
    wf = signal_approval(wf, tok, ch, "analyst-1", "approve")
    return wf


def test_no_tier2_action_in_any_playbook_dry_run():
    for pb_id in PLAYBOOKS:
        plan = dry_run(pb_id, "c", "t")
        assert all(p["tier"] in (0, 1) for p in plan), pb_id
        assert all(p["action"] not in HUMAN_ONLY_ACTIONS for p in plan), pb_id


def test_every_tier1_action_has_a_rollback():
    for a in ACTION_TABLE.values():
        if a.tier == 1:
            assert a.rollback is not None, a.action_id
            assert a.rollback in ACTION_TABLE, a.action_id
            assert a.reversible is True


def test_tier2_actions_unreachable_from_auto_table():
    for a in HUMAN_ONLY_ACTIONS:
        assert a not in ACTION_TABLE, a


def test_approval_timeout_escalates_never_auto_approves():
    wf = WorkflowInstance("P1", "case-1", "host-1")
    wf = run_auto_steps(wf)
    assert wf.state == "awaiting_approval"
    for _ in range(16):
        wf = tick(wf)
    assert wf.state == "escalated", wf.state
    assert wf.pending_action is not None  # still gated, not executed


def test_wrong_approval_token_rejected():
    wf = WorkflowInstance("P3", "case-1", "host-1")
    wf = run_auto_steps(wf)
    ch = OutOfBandApprovalChannel()
    tok = ch.request_approval(_packet(), wf.pending_action)
    wf.pending_token_hash = ch.token_hash(tok)
    try:
        signal_approval(wf, "deadbeef-wrong-token", ch, "analyst-1", "approve")
    except ValueError:
        pass
    else:
        raise AssertionError("wrong token was accepted")
    assert wf.state == "awaiting_approval"


def test_approved_tier1_executes_once_idempotency():
    wf = _approved_workflow("P3")
    wf = execute_approved(wf)
    assert wf.state == "done"
    executed_once = [a for a, _ in wf.executed]
    assert executed_once.count("isolate_workstation") == 1
    # re-running the auto steps must not re-execute (same idempotency key)
    wf2 = run_auto_steps(wf)
    assert [a for a, _ in wf2.executed].count("isolate_workstation") == 1


def test_idempotency_key_stable_and_target_bound():
    k1 = idempotency_key("playbooks-v3.0.0", "c1", "isolate_workstation", "h1")
    k2 = idempotency_key("playbooks-v3.0.0", "c1", "isolate_workstation", "h1")
    k3 = idempotency_key("playbooks-v3.0.0", "c1", "isolate_workstation", "h2")
    assert k1 == k2 and k1 != k3


def test_auto_closed_verdict_cannot_trigger_tier1():
    ok, _ = gate_allows("benign_explained", "pass", 1)
    assert ok is False
    ok0, _ = gate_allows("benign_explained", "pass", 0)
    assert ok0 is True  # Tier 0 (preserve evidence) is never blocked
    plan = dry_run("P1", "c", "t", verdict="benign_explained",
                   auto_clear="pass")
    assert all(p["blocked"] for p in plan if p["tier"] == 1)


def test_approval_packet_requires_all_seven_fields():
    try:
        build_packet("c", "P1", what_fired="x")
    except ValueError:
        pass
    else:
        raise AssertionError("incomplete packet was accepted")


def test_break_glass_needs_two_people_expires_and_pages():
    bg = BreakGlass()
    try:
        bg.fire(0, 5)
    except ValueError:
        pass
    else:
        raise AssertionError("break-glass fired without enablement")
    bg.enable("ic-1", 0)
    bg.enable("ic-2", 0)
    assert bg.active
    out = bg.fire(10, 5)
    assert out["paged_incident_commander"] is True
    assert out["scope"].startswith("workstations only")
    bg2 = BreakGlass()
    bg2.enable("ic-1", 0)
    bg2.enable("ic-2", 0)
    try:
        bg2.fire(61, 5)  # past the 60-minute expiry
    except ValueError:
        pass
    else:
        raise AssertionError("expired break-glass fired")

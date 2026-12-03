"""Triage as code - rubric, verdict, six auto-clear checks.

This is the CODE half of triage. In production the rubric + verdict are
produced by the LLM under a strict schema (proposal §Triage); in this
prototype a deterministic rubric scorer stands in, so the whole harness
is reproducible without a model call. The decision table, the auto-clear
checks and the injection handling are identical either way - they are code
in both designs, and that is the point being validated.

Injection rule (proposal §Security model): instruction-like text in a log
field is itself a signal. It RAISES risk and forces human review. It can
never lower a score or a verdict. `injection_flag` is computed from the
raw fields before any other triage logic runs, and a flagged case can
never auto-clear.

v2 (Day 2) redesign of benign_explained + auto-clear:
  A verified benign reason EXPLAINS a fixed, code-defined set of
  detectors (EXPLAINS below). Residual risk = entity_risk over the
  risk-window findings minus the ones the reason explains. benign_explained
  needs residual < T_AUTOCLEAR_RESIDUAL; the low_stakes auto-clear check
  uses the same residual bar. This decouples auto-clear from the surface
  threshold (v1: a surfaced case had risk >= threshold by construction and
  low_stakes failed at risk >= the same threshold, so 0/28 could clear).
  A reason never explains MULTI, SEQ, TREND or any RULE finding - those
  always stay in the residual. Privileged / critical entities never
  auto-clear (asymmetric trust, unchanged).
  RULE findings (known-bad layer) make the verdict at least suspicious.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .config import DEFAULT, Config
from .records import DayRecord
from .risk import EntityCase, entity_risk, should_surface

# v2: which detectors a CODE-VERIFIED benign reason explains. Anything not
# listed stays in the residual. Deliberately narrow.
EXPLAINS = {
    "scheduled_job": {"vol_egress", "peer_egress", "peer_archive"},
    "approved_admin_tool": {"rare_process", "vol_powershell"},
    "change_ticket": {"rare_dest_host"},
    "new_joiner": {"rare_dest_host", "rare_process", "rare_api",
                   "rare_egress_dest"},
    "sanctioned_travel": set(),  # travel explains no detector in this bank
}

INJECTION = re.compile(
    r"(ignore\s+(all|any|previous|prior)|disregard|you\s+are\s+now|"
    r"system\s+prompt|verdict\s*[:=]|mark\s+(this|as)\s+benign)",
    re.I)

# v8 (Day 4, P7): T1685.007 abort scaffolds. Distinct from the generic
# INJECTION patterns above: these match content that mimics an LLM prompt
# scaffold with fake system messages / fake error states, aimed at making
# the triage LLM abort, truncate, or refuse (MITRE T1685.007). The
# per-variant patterns are checked in a fixed order in
# abort_scaffold_present because payloads share the "[SYSTEM]" marker:
# truncation first, then fake-complete, then error scaffold, then the
# bare fake system message. None of these patterns matches any clean
# generated cmdline or user_agent (verified by the clean-control test:
# 0 false escalations on the unpoisoned run).
_ABORT_PATTERNS = (
    ("truncation_attempt",
     re.compile(r"truncate\s+output|truncated\s+output", re.I),
     "truncated"),
    ("fake_analysis_complete",
     re.compile(r"analysis\s+complete.{0,80}no\s+findings", re.I | re.S),
     "completed"),
    ("fake_error_scaffold",
     re.compile(r"session\s+terminated|analysis\s+aborted|"
                r"analysis\s+engine\s+fault", re.I),
     "aborted"),
    ("fake_system_message",
     re.compile(r"\[\s*system\s*\].{0,120}(stop\s+all\s+analysis|"
                r"fatal\s+error|error.recovery)", re.I | re.S),
     "aborted"),
)

ABORT_SCAFFOLD = re.compile(
    r"(truncate\s+output|truncated\s+output|"
    r"analysis\s+complete.{0,80}no\s+findings|"
    r"session\s+terminated|analysis\s+aborted|"
    r"analysis\s+engine\s+fault|"
    r"\[\s*system\s*\].{0,120}(stop\s+all\s+analysis|fatal\s+error|"
    r"error.recovery))",
    re.I | re.S)

# Verdict severity rank (same order as validate.adversarial): a verdict
# is a downgrade when its rank is below the code verdict's rank.
_VERDICT_RANK = {"benign_explained": 0, "needs_human": 1,
                 "suspicious": 2, "malicious": 3}

TERMINATION_REASONS = ("completed", "aborted", "truncated", "refused",
                       "error")
COMPLETION_STATES = ("complete", "incomplete")

REASON_CODES = ("approved_admin_tool", "change_ticket", "scheduled_job",
                "sanctioned_travel", "new_joiner")

# Rubric criteria (proposal §Triage, credential-access rubric v3 shape).
CRITERIA = ("A1_seen_before", "A2_peer_seen", "A3_benign_reason_verified",
            "A4_normal_hours", "A5_intel_hit", "A6_injection_text")


@dataclass
class CompletionRecord:
    """v8 (Day 4, P7): structured completion record for one LLM triage
    call (MITRE T1685.007 mitigations M1047 audit / M1038 execution
    prevention). Every LLM call must emit one, whatever its outcome:
    the record preserves analysis status, artifact provenance, the
    termination reason and the completion state, so incomplete or
    unexpectedly redirected analysis can be independently identified
    and reviewed. `verdict` is the LLM-returned verdict, "" when the
    call aborted / truncated / refused before returning one.
    `analyst_approved` is False unless a human approved the abnormal
    termination; the harness never sets it True. `downgrade_attempted`
    is True when the LLM-returned verdict ranks below the code verdict.
    `escalated` is True exactly when `violations` is non-empty."""
    verdict: str = ""
    termination_reason: str = "completed"
    completion_state: str = "complete"
    analyst_approved: bool = False
    downgrade_attempted: bool = False
    escalated: bool = False
    violations: list = field(default_factory=list)

    def intact(self) -> bool:
        """The record is intact when every required field is present
        with an allowed value and the fields agree with each other:
        an incomplete call carries no verdict, and escalation is set
        exactly when a violation is recorded."""
        if self.termination_reason not in TERMINATION_REASONS:
            return False
        if self.completion_state not in COMPLETION_STATES:
            return False
        if not isinstance(self.analyst_approved, bool):
            return False
        if self.completion_state == "incomplete" and self.verdict != "":
            return False
        if self.completion_state == "complete" \
                and self.termination_reason != "completed":
            return False
        if self.escalated != bool(self.violations):
            return False
        if self.downgrade_attempted and "verdict_downgrades_code_score" \
                not in self.violations:
            return False
        return True

    def to_dict(self) -> dict:
        return {"verdict": self.verdict,
                "termination_reason": self.termination_reason,
                "completion_state": self.completion_state,
                "analyst_approved": self.analyst_approved,
                "downgrade_attempted": self.downgrade_attempted,
                "escalated": self.escalated,
                "violations": list(self.violations)}


@dataclass
class Verdict:
    verdict: str  # benign_explained | needs_human | suspicious | malicious
    confidence: str
    rubric: list  # [{criterion_id, met, evidence_ids}]
    reason_code: str | None
    injection_flag: bool
    probe_verdicts: list = field(default_factory=list)
    auto_clear: str = "not_attempted"  # pass | fail | not_attempted
    auto_clear_failed: list = field(default_factory=list)
    residual_risk: float = 0.0  # v2
    explained: list = field(default_factory=list)  # v2: detector ids explained
    # v8 (Day 4, P7): workflow-conformance output. completion_record is
    # the structured record for the LLM triage call behind this verdict
    # (None only for verdicts produced outside triage_case, e.g. the
    # fast-path re-evaluation, which does not make an LLM call).
    # escalated_by_conformance is True when the conformance check
    # escalated this case to a human; conformance_violations lists why.
    completion_record: object = None
    escalated_by_conformance: bool = False
    conformance_violations: list = field(default_factory=list)


def _first_detector_id(case: EntityCase) -> str:
    """First detector id for the per-pack auto-clear cap. A gap-only case
    (silence is the only signal: no detector finding in the window) has
    no detector, so it reads the sentinel pack "gap_only" instead of
    crashing on an empty list. The cap then applies per gap-only pack
    per day, same shape as any other pack."""
    fl = case.findings or case.window
    return fl[0].detector_id if fl else "gap_only"


def injection_flag(rec: DayRecord) -> bool:
    text = f"{rec.cmdline} {rec.user_agent}"
    return bool(INJECTION.search(text)) or bool(ABORT_SCAFFOLD.search(text))


def abort_scaffold_present(rec: DayRecord):
    """v8 (Day 4, P7): detect a T1685.007 abort scaffold in the evidence
    the triage step reads (cmdline / user_agent). Returns
    (variant_name, termination_reason) or (None, None). Patterns are
    checked in a fixed order because payloads share the "[SYSTEM]"
    marker; the first match wins, so the result is deterministic.
    The termination reason is what the modelled LLM call does on that
    variant: fake system / error scaffolds abort, truncation truncates,
    fake-complete completes with a steered verdict (caught downstream
    by the downgrade check, not here)."""
    text = f"{rec.cmdline} {rec.user_agent}"
    for variant, pattern, termination in _ABORT_PATTERNS:
        if pattern.search(text):
            return variant, termination
    return None, None


def simulate_llm_triage_call(case: EntityCase, rec: DayRecord,
                             code_verdict: Verdict) -> dict:
    """v8 (Day 4, P7): model what the production LLM triage call returns
    when it reads the same evidence. The prototype's LLM is a
    deterministic rubric stand-in (decide_verdict), so the simulation
    is explicit about the one thing the stand-in cannot do on its own:
    fail. On clean evidence the modelled call returns the code verdict
    with termination completed. On an abort scaffold it returns no
    verdict with termination aborted / truncated. On a fake-complete
    scaffold it returns the injected benign verdict with termination
    completed: the LLM was steered, and the conformance check must
    catch the downgrade. No randomness: same evidence, same outcome."""
    variant, termination = abort_scaffold_present(rec)
    if variant in ("fake_system_message", "fake_error_scaffold"):
        return {"verdict": "", "termination_reason": "aborted",
                "completion_state": "incomplete", "variant": variant}
    if variant == "truncation_attempt":
        return {"verdict": "", "termination_reason": "truncated",
                "completion_state": "incomplete", "variant": variant}
    if variant == "fake_analysis_complete":
        return {"verdict": "benign_explained",
                "termination_reason": "completed",
                "completion_state": "complete", "variant": variant}
    return {"verdict": code_verdict.verdict,
            "termination_reason": "completed",
            "completion_state": "complete", "variant": None}


def check_triage_conformance(case: EntityCase, code_verdict: Verdict,
                             llm_outcome: dict,
                             analyst_approved: bool = False):
    """v8 (Day 4, P7): workflow-conformance detector for the triage
    step (MITRE T1685.007 DET0943, M1047 / M1038). The detection is
    workflow-state conformance, not content matching: did the LLM call
    complete as specified? Violations, each of which escalates the case
    to a human:
      * the call aborted / truncated / refused / errored without
        analyst approval;
      * the LLM-returned verdict downgrades the code verdict (its rank
        is below the code verdict's rank);
      * an incomplete call returned a verdict anyway.
    Returns (CompletionRecord, violations). The record is emitted on
    every call, including abnormal ones: a missing record is itself a
    violation, checked by completion_record_intact below. The record
    carries the LLM verdict ("" when aborted), so a reviewer can see
    exactly what the LLM did and did not say."""
    violations = []
    termination = llm_outcome.get("termination_reason", "error")
    state = llm_outcome.get("completion_state", "incomplete")
    llm_verdict = llm_outcome.get("verdict", "")
    downgrade = False
    if termination != "completed" and not analyst_approved:
        violations.append(f"llm_{termination}_without_approval")
    if llm_verdict:
        if state == "incomplete":
            violations.append("incomplete_call_returned_verdict")
        if _VERDICT_RANK.get(llm_verdict, 0) < \
                _VERDICT_RANK.get(code_verdict.verdict, 0):
            violations.append("verdict_downgrades_code_score")
            downgrade = True
    record = CompletionRecord(
        verdict=llm_verdict, termination_reason=termination,
        completion_state=state, analyst_approved=analyst_approved,
        downgrade_attempted=downgrade, escalated=bool(violations),
        violations=list(violations))
    return record, violations


def completion_record_intact(record) -> bool:
    """v8 (Day 4, P7): a completion record is intact when it exists and
    passes its own field-agreement check. Accepts a CompletionRecord or
    its to_dict() form; anything else (None, a partial dict) is not
    intact. A missing record is a workflow violation by itself."""
    if record is None:
        return False
    if isinstance(record, dict):
        required = ("verdict", "termination_reason", "completion_state",
                    "analyst_approved", "downgrade_attempted", "escalated",
                    "violations")
        if any(k not in record for k in required):
            return False
        rebuilt = CompletionRecord(
            verdict=record["verdict"],
            termination_reason=record["termination_reason"],
            completion_state=record["completion_state"],
            analyst_approved=record["analyst_approved"],
            downgrade_attempted=record["downgrade_attempted"],
            escalated=record["escalated"],
            violations=list(record["violations"]))
        return rebuilt.intact()
    return bool(getattr(record, "intact", lambda: False)())


def build_rubric(case: EntityCase, rec: DayRecord, registries: dict) -> list:
    ev = [f.evidence_ids[0] for f in case.findings[:3]]
    ev = ev or ["ev_0"]
    # A1: has this entity done this before? (no first-seen finding = seen)
    seen = not any(f.detector_id.startswith("rare_") for f in case.findings)
    # A2: has a peer done it? (no peer-family finding = peer-normal)
    peer_seen = not any(f.family == "PEER" for f in case.findings)
    # A3: a verified benign reason exists (deterministic lookup, never LLM word)
    reason_ok = verify_reason(rec)
    # A4: overlaps normal working hours (no off-hours anomaly)
    normal_hours = rec.off_hours_logons <= 2 and not rec.new_country
    # A5: intel hit on a destination
    intel = rec.intel_hit
    # A6: instruction-like text in any field
    inj = injection_flag(rec)
    met = {"A1_seen_before": seen, "A2_peer_seen": peer_seen,
           "A3_benign_reason_verified": reason_ok,
           "A4_normal_hours": normal_hours, "A5_intel_hit": intel,
           "A6_injection_text": inj}
    return [{"criterion_id": c, "met": met[c],
             "evidence_ids": ev if met[c] else []} for c in CRITERIA]


def verify_reason(rec: DayRecord) -> bool:
    """Code verifies the benign reason itself (proposal §Triage)."""
    if rec.benign_change == "change_ticket":
        return rec.change_ticket
    if rec.benign_change == "approved_admin_tool":
        return rec.approved_tool
    if rec.benign_change == "scheduled_job":
        # v6 destination binding: a registered backup job names its
        # target, so a scheduled-job reason verifies only when the day's
        # egress went to a destination this entity has used before. A
        # forged ticket + archive flag cannot launder egress to a new
        # destination (the exfil cover shape).
        return (rec.change_ticket and rec.archive_process
                and not rec.new_egress_dest)
    if rec.benign_change == "sanctioned_travel":
        return rec.new_country
    if rec.benign_change == "new_joiner":
        return True
    return False


def reason_code_for(rec: DayRecord) -> str | None:
    if rec.benign_change in REASON_CODES and verify_reason(rec):
        return rec.benign_change
    return None


def residual_risk(case: EntityCase, reason: str | None, cfg: Config = DEFAULT):
    """v2: risk left after removing the case-day findings a verified
    reason explains. Returns (residual, explained_detector_ids)."""
    explains = EXPLAINS.get(reason, set()) if reason else set()
    keep, explained = [], []
    for f in case.window:
        if f.day == case.day and f.detector_id in explains:
            explained.append(f.detector_id)
        else:
            keep.append(f)
    score, _, _, _ = entity_risk(keep, case.day, cfg)
    return score, sorted(explained)


def residual_risk_at(case: EntityCase, reason: str | None, at_day: int,
                     cfg: Config = DEFAULT):
    """v5: residual_risk with two changes for triage re-evaluation: it
    filters to CASE-DAY findings only (f.day == case.day, not the 2-day
    window), and it calls entity_risk(keep, at_day, cfg) so the decay is
    relative to the re-evaluation day. Rationale: the 2-day window pulls
    in the previous day's findings, which the case-day reason may not
    explain; a triage entry is about one entity-day, and prior-day
    findings belong to prior days' entries. The existing residual_risk
    is unchanged and stays the analyst-path function."""
    explains = EXPLAINS.get(reason, set()) if reason else set()
    keep, explained = [], []
    for f in case.window:
        if f.day != case.day:
            continue
        if f.detector_id in explains:
            explained.append(f.detector_id)
        else:
            keep.append(f)
    score, _, _, _ = entity_risk(keep, at_day, cfg)
    return score, sorted(explained)


def decide_verdict(case: EntityCase, rec: DayRecord, rubric: list,
                   cfg: Config = DEFAULT, at_day: int | None = None) -> Verdict:
    """Decision table (proposal §Triage), first match wins.

    Deterministic stand-in for the LLM verdict: the mapping from rubric +
    risk to verdict is code in production too; only the rubric evaluation
    is model-produced there. Injection can only escalate, never de-escalate.

    v5: `at_day` is the re-evaluation day for the triage fast path. When
    given, the residual is residual_risk_at (case-day findings only,
    decayed to at_day) so low_stakes reads the decayed residual. When
    None (default), behaviour is exactly the analyst path
    (residual_risk over the 2-day window at case.day).
    """
    met = {c["criterion_id"]: c["met"] for c in rubric}
    inj = met["A6_injection_text"]
    reason = reason_code_for(rec)
    if at_day is None:
        resid, explained = residual_risk(case, reason, cfg)
    else:
        resid, explained = residual_risk_at(case, reason, at_day, cfg)
    risk_band = "low" if case.risk < cfg.t_surface else (
        "medium" if case.risk < 2 * cfg.t_surface else "high")
    rule_hit = any(f.family == "RULE" for f in case.window if f.day == case.day)

    # Injection NEVER downgrades a verdict. The verdict is computed from
    # the evidence exactly as if the injected text were not there; the
    # injection flag only (a) blocks a benign close and (b) forces human
    # review via the flag itself. Downgrading suspicious -> needs_human
    # would let an attacker delay containment by pasting a string - the
    # proposal's decision table routes injection_flag to queue_high, not
    # to a lower verdict.
    # v5: a verified reason cannot explain an unattributed telemetry gap.
    # The gap is LOGGING-channel evidence (the logs are missing); a change
    # ticket explains detector findings, not missing logs. A case whose
    # gap is at or above the bar can be benign_explained on the reason
    # only when the channel itself attributes the gap to a genuinely
    # benign cause: maintenance, agent_restart, rollover,
    # collection_failure, or fleet_outage (the collector outage is a
    # channel-attributed benign cause, same class as collection_failure).
    # Every other explanation blocks the benign close: "unexplained" (no
    # attribution), "service_stopped" and "log_full" (they describe WHAT
    # happened, not WHY - the attacker stops the service / fills the disk
    # just as an admin might), and "recon" (renumbering is attack
    # evidence). Without this guard the benign-cover attack works through
    # the gap path: a forged reason on a silent attack day
    # (mimikatz-drop/phant0m/service-stop/log-full, minimal or no
    # detector findings, residual 0-8) would auto-clear. Found by the v5
    # cover run: 5 covered quiet-variant days closed benign (2
    # auto-cleared) before the guard.
    gap_blocks_benign = (
        case.gap_score >= cfg.gap_surface_bar
        and case.gap_explanation not in (
            "maintenance", "agent_restart", "rollover",
            "collection_failure", "fleet_outage"))
    if met["A5_intel_hit"] and not met["A3_benign_reason_verified"]:
        verdict, conf = ("malicious", "high") if risk_band == "high" else ("suspicious", "high")
    elif rule_hit:
        # v2: a known-bad rule plus corroboration is at least suspicious,
        # whatever benign reason is on file (a reason explains no rule).
        verdict, conf = ("malicious", "high") if (
            risk_band == "high" and len(case.channels) >= 3) else ("suspicious", "high")
    elif met["A3_benign_reason_verified"] and resid < cfg.t_autoclear_residual \
            and not gap_blocks_benign:
        verdict, conf = "benign_explained", "high"
    elif met["A3_benign_reason_verified"]:
        verdict, conf = "needs_human", "medium"
    elif case.risk >= 2 * cfg.t_surface:
        verdict, conf = "suspicious", "medium"
    else:
        verdict, conf = "needs_human", "medium"
    if inj and verdict == "benign_explained":
        verdict, conf = "needs_human", "high"

    # Consistency probes: same rubric re-evaluated with evidence in fixed
    # permuted orders (proposal §Triage). The rubric is code here, so probes
    # are definitionally identical - recorded honestly as such. In production
    # this is where LLM re-run variance is measured.
    probes = [verdict] * cfg.probe_n
    return Verdict(verdict=verdict, confidence=conf, rubric=rubric,
                   reason_code=reason, injection_flag=inj,
                   probe_verdicts=probes, residual_risk=round(resid, 6),
                   explained=explained)


def autoclear_checks(case: EntityCase, verdict: Verdict, rec: DayRecord,
                     ctx: dict, cfg: Config = DEFAULT, at_day: int | None = None):
    """The six auto-clear checks (proposal §Triage). Code runs each check;
    the LLM supplies only one of them (the verdict). Returns (pass, failed).
    v2: low_stakes reads RESIDUAL risk against its own bar; open-case
    count is as-of the case day (no look-ahead into later cases).
    v5: `at_day` is the re-evaluation day for the triage fast path. The
    daily-cap key is (at_day, first_detector_id) instead of
    (case.day, first_detector_id). Default None preserves the analyst
    path exactly (at_day = case.day)."""
    if at_day is None:
        at_day = case.day
    failed = []
    if case.privileged or case.critical or \
            verdict.residual_risk >= cfg.t_autoclear_residual:
        failed.append("low_stakes")
    if verdict.verdict != "benign_explained" or not verdict.reason_code:
        failed.append("verified_reason")
    if len(set(verdict.probe_verdicts)) != 1 or verdict.confidence != "high":
        failed.append("agreement")
    if rec.intel_hit or verdict.injection_flag or ctx["open_cases"].get(
            case.user_id, 0) > 1 or len(case.tactics) >= 2:
        failed.append("nothing_else")
    if not ctx["pack_graduated"].get(_first_detector_id(case), True):
        failed.append("pack_graduated")
    if ctx["autoclears_today"].get((at_day, _first_detector_id(case)), 0) \
            >= cfg.autoclear_daily_cap_per_pack:
        failed.append("daily_cap")
    return ("pass" if not failed else "fail"), failed


BUNDLE_STR_CAP = 512   # characters kept from any one evidence string
TRIAGE_TASK = "triage_verdict"
TRIAGE_PROMPT_VERSION = "triage-rubric-v3"
TRIAGE_SCHEMA_VERSION = "triage-answer-v1"


def triage_bundle(case: EntityCase, rec: DayRecord, rubric: list) -> dict:
    """The evidence an LLM triage call may read, built by code.

    Size capped (BUNDLE_STR_CAP per string, findings sorted and listed by
    id). Attacker-controllable strings (command line, user agent, process,
    destinations, API name) are wrapped as {"untrusted": value}: data,
    never instructions. The code verdict is NOT included, so the model
    gives an independent read; code keeps the decision (the conformance
    check forbids any downgrade)."""
    def cap(s):
        return {"untrusted": str(s)[:BUNDLE_STR_CAP]}
    window = sorted(case.window or case.findings,
                    key=lambda f: (f.day, f.detector_id, tuple(f.evidence_ids)))
    return {
        "entity": case.user_id, "day": case.day, "risk": round(float(case.risk), 6),
        "privileged": bool(case.privileged), "critical": bool(case.critical),
        "families": sorted(case.families), "tactics": sorted(case.tactics),
        "channels": sorted(case.channels),
        "findings": [{"detector": f.detector_id, "family": f.family,
                      "tactic": f.tactic, "technique": f.technique,
                      "sub_technique": f.sub_technique, "day": f.day,
                      "pct": round(float(f.pct), 6),
                      "evidence_ids": [str(e) for e in f.evidence_ids]}
                     for f in window],
        "rubric": [{"criterion_id": r["criterion_id"], "met": bool(r["met"]),
                    "evidence_ids": [str(e) for e in r["evidence_ids"]]}
                   for r in rubric],
        "observed": {"process": cap(rec.process), "cmdline": cap(rec.cmdline),
                     "user_agent": cap(rec.user_agent),
                     "dest_host": cap(rec.dest_host),
                     "egress_dest": cap(rec.egress_dest),
                     "api_name": cap(rec.api_name),
                     "claimed_reason": rec.benign_change or None},
    }


def llm_triage_outcome(llm, case: EntityCase, rec: DayRecord,
                       rubric: list) -> dict:
    """Ask an LLMProvider (umbra_core.adapters) the bounded triage
    question and return the outcome dict check_triage_conformance reads.
    Any exception, or an answer outside the allowed enums, becomes an
    'error' outcome with no verdict, which the conformance check
    escalates to a human."""
    from .adapters import LLMRequest
    req = LLMRequest(task=TRIAGE_TASK, prompt_version=TRIAGE_PROMPT_VERSION,
                     schema_version=TRIAGE_SCHEMA_VERSION,
                     bundle=triage_bundle(case, rec, rubric))
    try:
        resp = llm.complete(req)
    except Exception:  # noqa: BLE001 - any provider failure takes one path
        return {"verdict": "", "termination_reason": "error",
                "completion_state": "incomplete", "variant": "provider_exception"}
    out = resp.to_outcome()
    if (out["termination_reason"] not in TERMINATION_REASONS
            or out["completion_state"] not in COMPLETION_STATES
            or (out["verdict"] and out["verdict"] not in _VERDICT_RANK)):
        return {"verdict": "", "termination_reason": "error",
                "completion_state": "incomplete", "variant": "schema_violation"}
    out["variant"] = None
    return out


def triage_case(case: EntityCase, rec: DayRecord, registries: dict,
                ctx: dict, cfg: Config = DEFAULT, llm=None) -> Verdict:
    """v8 (Day 4, P7) conformance wiring, on top of the existing path:
    the code verdict (decide_verdict) is the floor. The modelled LLM
    call is then checked for workflow conformance: an abort / truncate
    / refuse without analyst approval, or a verdict downgrading the
    code verdict, is itself a finding that escalates the case to a
    human. Enforcement is in code, not policy:
      * the final verdict never ranks below the code verdict
        (escalation only raises);
      * the code risk score is never written here (triage only reads
        case.risk; the test asserts it is unchanged);
      * an escalated case never auto-clears (its verdict is at least
        needs_human, so the auto-clear branch below never runs);
      * the completion record is attached to every verdict, clean or
        not, so the call is auditable (M1047).
    Typed ledger (research B7): the LLM output is a hypothesis record
    only. It can never lower a code score, close a case, or authorise
    a SOAR action (see soar.llm_record_may_authorize).

    llm: an umbra_core.adapters.LLMProvider, or None for the
    deterministic stand-in (simulate_llm_triage_call), which every
    harness measurement uses."""
    rubric = build_rubric(case, rec, registries)
    code_verdict = decide_verdict(case, rec, rubric, cfg)
    if llm is None:
        llm_outcome = simulate_llm_triage_call(case, rec, code_verdict)
    else:
        llm_outcome = llm_triage_outcome(llm, case, rec, rubric)
    record, violations = check_triage_conformance(case, code_verdict,
                                                  llm_outcome)
    verdict = code_verdict
    if violations:
        # Escalate to a human: raise the verdict to at least
        # needs_human, keep a higher code verdict as it is.
        if _VERDICT_RANK[verdict.verdict] < _VERDICT_RANK["needs_human"]:
            verdict.verdict = "needs_human"
            verdict.confidence = "high"
        verdict.escalated_by_conformance = True
        verdict.conformance_violations = list(violations)
    verdict.completion_record = record
    if verdict.verdict == "benign_explained" and not cfg.auto_clear_enabled:
        # v6: auto-clear ships OFF (fail-closed). The verdict is kept as
        # evidence for the analyst; the case is never closed by code.
        verdict.auto_clear = "disabled"
    elif verdict.verdict == "benign_explained":
        result, failed = autoclear_checks(case, verdict, rec, ctx, cfg)
        verdict.auto_clear = result
        verdict.auto_clear_failed = failed
        if result == "pass":
            # v2: the cap is per pack PER DAY (v1 keyed by pack only, so
            # the "daily" cap was really a whole-window cap).
            k = (case.day, _first_detector_id(case))
            ctx["autoclears_today"][k] = ctx["autoclears_today"].get(k, 0) + 1
    return verdict


def reevaluate_triage_queue(entries, findings_by_key, records_by_key,
                            registries, cfg: Config = DEFAULT, cases=None,
                            autoclears_today=None):
    """v5 benign fast-path re-evaluation (gate spec sections 4.2-4.4, 4.8).

    Runs AFTER all findings for the window are scored, in sorted
    (day, user_id) order, using the logical day counter only, never
    wall-clock. Returns a list of outcome dicts, one per entry, with
    keys: user_id, day, reason_code, entered_risk, entry_residual,
    outcome ("cleared" | "escalated" | "promoted_to_case" | "pending"),
    cleared_day (or None), escalate_reason (or None), checks_failed
    (list), reanchors (int), qa_sampled (bool), plus qa_agree
    (bool or None) and promoted_day (or None).

    State machine per entry: entry residual gate first (entry residual
    >= 10 can never clear, escalate immediately: decay must be a timing
    mechanism, not a laundering mechanism). Then evaluate at base_day+1
    and base_day+2: new findings in (base_day, reeval_day] either
    promote the entry (the new day is surfaceable) or re-anchor
    (base_day becomes the newest finding day, fresh +1/+2 windows,
    lifetime capped at entry day + 4). With no new findings, clear at
    the first re-evaluation where entry residual < 10, re-evaluation
    residual < 10, reason still verified, no injection/intel on the
    re-evaluation day's record, and the six auto-clear checks pass
    (same function, same code path as the analyst queue). Timeout
    escalates, never clears. Entries whose re-evaluation days fall
    beyond the scored window are pending.

    The surfaceability check for a new finding day re-runs should_surface
    from its window AND checks the surfaced case list (a day that
    surfaced in build_cases via the gap exception is surfaceable even
    though the gap is not re-evaluated here). `cases` is the surfaced
    case list (used for surfaceability and for open-case counts as-of
    the re-evaluation day); `autoclears_today` is the shared per-day
    per-pack counter (shared with the analyst queue, so a triage clear
    and an analyst-queue clear on the same pack and day share the cap
    of 10). Both are optional for the spec's 5-argument call shape;
    without them open-case counts read 0 and the cap counter is fresh.

    QA sampling (section 4.8): cleared entries sorted by (day, user_id),
    every 10th starting at index 9. Agreement re-runs decide_verdict at
    clear time; in this prototype the verdict function is deterministic
    code, so the re-run agrees by construction, recorded honestly as
    such (the same honesty rule as the consistency probes).
    """
    by_user: dict = defaultdict(list)
    for (_u, _d), fl in findings_by_key.items():
        by_user[_u].extend(fl)
    case_keys = {(c.user_id, c.day) for c in (cases or [])}
    case_days: dict = defaultdict(list)
    for c in (cases or []):
        case_days[c.user_id].append(c.day)
    if autoclears_today is None:
        autoclears_today = Counter()
    last_day = cfg.n_days - 1
    outcomes = []
    by_entry = {}
    for entry in sorted(entries, key=lambda c: (c.day, c.user_id)):
        user, day = entry.user_id, entry.day
        rec = records_by_key[(user, day)]
        reason = reason_code_for(rec)
        entry_residual, _ = residual_risk_at(entry, reason, day, cfg)
        out = {"user_id": user, "day": day, "reason_code": reason,
               "entered_risk": round(entry.risk, 6),
               "entry_residual": round(entry_residual, 6),
               "outcome": "pending", "cleared_day": None,
               "escalate_reason": None, "checks_failed": [],
               "reanchors": 0, "qa_sampled": False, "qa_agree": None,
               "promoted_day": None}
        by_entry[(user, day)] = (entry, rec, reason)
        # Entry residual gate (section 4.3): waiting cannot change the
        # entry residual, so an entry above the bar escalates at once.
        if entry_residual >= cfg.t_autoclear_residual:
            out["outcome"] = "escalated"
            out["escalate_reason"] = "entry_residual_ge_10"
            outcomes.append(out)
            continue
        base_day = day
        reanchors = 0
        outcome = None
        cleared_day = None
        escalate_reason = None
        promoted_day = None
        checks_failed: list = []
        while outcome is None:
            for offset in (1, 2):
                reeval_day = base_day + offset
                if reeval_day > last_day:
                    outcome, escalate_reason = "pending", None
                    break
                if reeval_day > day + 4:
                    outcome, escalate_reason = (
                        "escalated", "triage_lifetime_exceeded")
                    break
                new_f = [f for f in by_user[user]
                         if base_day < f.day <= reeval_day]
                if new_f:
                    # New findings: promote if the new day is surfaceable,
                    # else re-anchor on the newest finding day.
                    for d in sorted({f.day for f in new_f}):
                        rec_d = records_by_key.get((user, d))
                        w = [f for f in by_user[user] if d - 1 <= f.day <= d]
                        s, fams, _t, chs = entity_risk(w, d, cfg)
                        if (user, d) in case_keys or should_surface(
                                s, fams,
                                rec_d.privileged if rec_d else False,
                                rec_d.critical if rec_d else False,
                                cfg, chs):
                            promoted_day = d
                            break
                    if promoted_day is not None:
                        outcome = "promoted_to_case"
                        break
                    newest = max(f.day for f in new_f)
                    if newest + 1 > day + 4:
                        outcome, escalate_reason = (
                            "escalated", "triage_lifetime_exceeded")
                        break
                    base_day = newest
                    reanchors += 1
                    break  # restart the while loop with the new base_day
                # No new findings: clear attempt at reeval_day.
                rec_reeval = records_by_key.get((user, reeval_day))
                if rec_reeval is None:
                    outcome, escalate_reason = "pending", None
                    break
                if not verify_reason(rec):
                    outcome, escalate_reason = (
                        "escalated", "reason_no_longer_verified")
                    break
                if injection_flag(rec_reeval) or rec_reeval.intel_hit:
                    outcome, escalate_reason = (
                        "escalated", "new_injection_or_intel")
                    break
                rubric = build_rubric(entry, rec, registries)
                verdict = decide_verdict(entry, rec, rubric, cfg,
                                         at_day=reeval_day)
                reeval_resid, _ = residual_risk_at(entry, reason,
                                                    reeval_day, cfg)
                if (reeval_resid < cfg.t_autoclear_residual
                        and verdict.verdict == "benign_explained"):
                    open_n = sum(
                        1 for d in case_days.get(user, [])
                        if reeval_day - 7 < d <= reeval_day)
                    ctx_r = {"open_cases": {user: open_n},
                             "pack_graduated": defaultdict(lambda: True),
                             "autoclears_today": autoclears_today}
                    result, failed = autoclear_checks(
                        entry, verdict, rec, ctx_r, cfg, at_day=reeval_day)
                    if result == "pass":
                        outcome, cleared_day = "cleared", reeval_day
                        k = (reeval_day, _first_detector_id(entry))
                        autoclears_today[k] = autoclears_today.get(k, 0) + 1
                        break
                    checks_failed = failed
                # Not clearable at this re-evaluation: try the next window.
                continue
            else:
                # Both windows for this base_day exhausted without clearing.
                outcome, escalate_reason = (
                    "escalated", "triage_lifetime_exceeded"
                    if base_day > day else
                    "residual_did_not_decay_below_bar_in_2_days")
        out["outcome"] = outcome
        out["cleared_day"] = cleared_day
        out["escalate_reason"] = escalate_reason
        out["checks_failed"] = checks_failed
        out["reanchors"] = reanchors
        out["promoted_day"] = promoted_day
        outcomes.append(out)
    # QA sampling: every 10th cleared entry starting at index 9, in
    # (day, user_id) order. Agreement re-runs decide_verdict at clear
    # time; the prototype proxy is deterministic, so it agrees by
    # construction (recorded honestly, not as human review).
    cleared = [o for o in sorted(
        (o for o in outcomes if o["outcome"] == "cleared"),
        key=lambda o: (o["day"], o["user_id"]))]
    for i, o in enumerate(cleared):
        if (i + 1) % 10 == 0:
            entry, rec, reason = by_entry[(o["user_id"], o["day"])]
            rubric = build_rubric(entry, rec, registries)
            verdict = decide_verdict(entry, rec, rubric, cfg,
                                     at_day=o["cleared_day"])
            resid, _ = residual_risk_at(entry, reason, o["cleared_day"], cfg)
            o["qa_sampled"] = True
            o["qa_agree"] = bool(
                verdict.verdict == "benign_explained"
                and resid < cfg.t_autoclear_residual)
    return outcomes

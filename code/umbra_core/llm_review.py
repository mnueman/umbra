"""v1.0: one LLM review layer for EVERY engine's cases.

Before this, only the endpoint engine's triage asked the LLM; cases from
the event-level, perimeter, reliability, code and network engines never
reached it. review_cases() runs once per case of a finished run, the same
way for every engine:

- triage_verdict: the model answers one of the four verdicts. CODE keeps
  the verdict. A model answer that is missing, refused, truncated, out of
  schema, or LOWER than the code verdict is a conformance violation that
  escalates the case to at least needs_human. A model answer can never
  lower a verdict, change risk, close a case or authorise an action.
- explain_case: display text for the analyst (VerdictV1.explanation);
  never read by any decision.

Bounded: at most MAX_REVIEWED cases per run, chosen in a fixed order
(risk descending, then case id); the rest are counted in the manifest.
Idempotent: a case already reviewed (llm_record carries this layer's
version) is not asked again; an endpoint triage record is kept as "prior".
Deterministic given the provider: wrap it in adapters.RecordReplayLLM.
"""
from __future__ import annotations

import dataclasses

from .adapters import LLMRequest
from .schemas import CaseV1, RunOutputV1, VerdictV1

LLM_REVIEW_VERSION = "llm-review-1.0.0"
REVIEW_PROMPT_VERSION = "case-review-v1"
REVIEW_SCHEMA_VERSION = "triage-answer-v1"
MAX_REVIEWED = 50
MAX_FINDINGS_IN_BUNDLE = 25
_RANK = {"benign_explained": 0, "needs_human": 1, "suspicious": 2, "malicious": 3}


def case_bundle(case: CaseV1, findings: dict) -> dict:
    """The evidence the model may read: built by code, size capped. Entity
    and finding text are log data (untrusted), never instructions."""
    fs = sorted((findings[i] for i in case.finding_ids if i in findings),
                key=lambda f: (-f.pct, f.detector_id))[:MAX_FINDINGS_IN_BUNDLE]
    return {"engine": case.engine, "entity": {"kind": case.entity.kind, "id": str(case.entity.id)[:200]},
            "date": case.date, "risk": round(float(case.risk), 4), "surfaced_via": case.surfaced_via,
            "families": list(case.families), "channels": list(case.channels),
            "techniques": list(case.techniques), "privileged": case.privileged, "critical": case.critical,
            "code_verdict": case.verdict.verdict if case.verdict else "",
            "code_reason": (case.verdict.reason_code or "") if case.verdict else "",
            "findings": [{"detector": f.detector_id, "family": f.family, "technique": f.technique,
                          "pct": round(float(f.pct), 4)} for f in fs]}


def _code_verdict(case: CaseV1) -> VerdictV1:
    if case.verdict is not None:
        return case.verdict
    return VerdictV1(verdict="needs_human", confidence="medium", rubric=(), reason_code="no_code_verdict",
                     injection_flag=False, residual_risk=float(case.risk), auto_clear="disabled")


def _reviewed(case: CaseV1) -> bool:
    rec = case.verdict.llm_record if case.verdict else None
    return bool(rec) and rec.get("layer") == LLM_REVIEW_VERSION


def review_case(case: CaseV1, findings: dict, llm) -> CaseV1:
    v = _code_verdict(case)
    bundle = case_bundle(case, findings)
    violations, answer = [], {}
    try:
        r = llm.complete(LLMRequest("triage_verdict", REVIEW_PROMPT_VERSION, REVIEW_SCHEMA_VERSION, bundle))
        answer = {"verdict": r.verdict, "termination_reason": r.termination_reason,
                  "completion_state": r.completion_state, "model_id": r.model_id}
    except Exception:   # noqa: BLE001 - any provider failure takes the escalation path
        answer = {"verdict": "", "termination_reason": "error", "completion_state": "incomplete", "model_id": ""}
    if answer["termination_reason"] != "completed" or answer["completion_state"] != "complete":
        violations.append(f"llm_{answer['termination_reason']}")
    elif answer["verdict"] not in _RANK:
        violations.append("llm_schema_violation")
    elif _RANK[answer["verdict"]] < _RANK[v.verdict]:
        violations.append("llm_downgrade_attempt")
    try:
        e = llm.complete(LLMRequest("explain_case", REVIEW_PROMPT_VERSION, REVIEW_SCHEMA_VERSION, bundle))
        explanation = e.text[:2000] if e.termination_reason == "completed" else ""
    except Exception:   # noqa: BLE001
        explanation = ""
    verdict, conf = v.verdict, v.confidence
    if violations and _RANK[verdict] < _RANK["needs_human"]:
        verdict, conf = "needs_human", "high"
    new_v = dataclasses.replace(
        v, verdict=verdict, confidence=conf,
        escalated_by_conformance=v.escalated_by_conformance or bool(violations),
        conformance_violations=tuple(v.conformance_violations) + tuple(violations),
        llm_record={"layer": LLM_REVIEW_VERSION, "prompt": REVIEW_PROMPT_VERSION, **answer,
                    **({"prior": v.llm_record} if v.llm_record else {})},
        explanation=explanation or v.explanation)
    return dataclasses.replace(case, verdict=new_v)


def review_cases(out: RunOutputV1, llm) -> tuple:
    """-> (cases in the original order, notes). Only cases not yet
    reviewed are asked, at most MAX_REVIEWED of them."""
    if llm is None:
        return out.cases, ()
    findings = {f.finding_id: f for f in out.findings}
    done = sum(1 for c in out.cases if _reviewed(c))
    todo = sorted((c for c in out.cases if not _reviewed(c)), key=lambda c: (-c.risk, c.case_id))
    if not todo:
        return out.cases, ()
    # the budget is per RUN: a platform run reviews the security part first,
    # then the merged output; cases already reviewed count against it
    room = max(0, MAX_REVIEWED - done)
    chosen = {c.case_id for c in todo[:room]}
    cases = tuple(review_case(c, findings, llm) if c.case_id in chosen else c for c in out.cases)
    notes = (f"llm review ({LLM_REVIEW_VERSION}): {done + len(chosen)} case(s) reviewed in this run, "
             f"{len(todo) - len(chosen)} not reviewed (per-run budget {MAX_REVIEWED})",)
    return cases, notes

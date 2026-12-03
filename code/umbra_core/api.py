"""umbra_core.api: the public front door.

Three calls cover the integration:

  onboard_source(sample_text, source_id)  -> SourceManifestV1
      What a log source can support: detectors on/off with the missing
      fields named, agents on, claimable ATT&CK pairs.
  detect_records(records, registries, ...)  -> RunOutputV1
      The endpoint engine on DayRecords (one per entity per day).
  to_* converters
      Internal engine objects -> the versioned schemas in
      umbra_core.schemas, for integrators who drive the engines directly.

Determinism contract: same inputs, same Config, same confirmed_bad and
same LLM recording give a RunOutputV1 with the same canonical bytes
(schemas.canonical_json). Code decides every score, gate, verdict and
proposed action; an LLM provider, when given, only answers the bounded
triage question and its answer passes the conformance check (it can
escalate a case, never downgrade one).
"""
from __future__ import annotations

from datetime import date, timedelta

from . import __version__
from .config import DEFAULT, Config
from .response import RESPONSE_VERSION, propose_actions, select_playbooks
from .schemas import (SCHEMA_VERSION, CaseV1, EntityRef, FindingV1, RubricItem,
                      RunManifestV1, RunOutputV1, VerdictV1, content_hash,
                      content_id, sorted_unique)

DEFAULT_BASE_DATE = "2026-11-02"   # day index 0: a Monday, so the core's
# day % 7 < 5 weekday rule matches calendar weekdays (see assemble.py)
from .triage import TRIAGE_PROMPT_VERSION  # noqa: E402
EXPLAIN_PROMPT_VERSION = "explain-v1"


def day_to_date(day: int, base_date: str = DEFAULT_BASE_DATE) -> str:
    """Integer day index -> ISO date."""
    return (date.fromisoformat(base_date) + timedelta(days=int(day))).isoformat()


def date_to_day(iso: str, base_date: str = DEFAULT_BASE_DATE) -> int:
    """ISO date -> integer day index."""
    return (date.fromisoformat(iso) - date.fromisoformat(base_date)).days


# --------------------------------------------------------------------------
# converters: engine objects -> schemas
# --------------------------------------------------------------------------
def finding_id(engine: str, f) -> str:
    """Deterministic finding id from the finding's identity fields."""
    return content_id("f", engine, f.detector_id, f.user_id, f.day,
                      list(f.evidence_ids), f.sub_technique)


def to_finding(f, engine: str = "endpoint", entity_kind: str = "user",
               base_date: str = DEFAULT_BASE_DATE) -> FindingV1:
    """detectors.Finding -> FindingV1."""
    return FindingV1(
        finding_id=finding_id(engine, f), engine=engine,
        detector_id=f.detector_id, family=f.family, channel=f.channel,
        agent=f.tactic, technique=f.technique, sub_technique=f.sub_technique,
        entity=EntityRef(entity_kind, f.user_id), day=f.day,
        date=day_to_date(f.day, base_date), pct=float(f.pct),
        raw=float(f.raw), weight=float(f.weight),
        evidence_ids=tuple(str(e) for e in f.evidence_ids))


def to_verdict(v, explanation: str = "") -> VerdictV1:
    """triage.Verdict -> VerdictV1."""
    rec = v.completion_record.to_dict() if v.completion_record is not None else None
    return VerdictV1(
        verdict=v.verdict, confidence=v.confidence,
        rubric=tuple(RubricItem(r["criterion_id"], bool(r["met"]),
                                tuple(str(e) for e in r["evidence_ids"]))
                     for r in v.rubric),
        reason_code=v.reason_code, injection_flag=bool(v.injection_flag),
        residual_risk=float(v.residual_risk), auto_clear=v.auto_clear,
        escalated_by_conformance=bool(v.escalated_by_conformance),
        conformance_violations=tuple(v.conformance_violations),
        llm_record=rec, explanation=explanation)


def surfaced_via(c) -> str:
    """Which gate let an endpoint case through."""
    if getattr(c, "adjacency", False):
        return "adjacency"
    if getattr(c, "near_miss", False):
        return "near_miss"
    if getattr(c, "gap_exception", False):
        return "gap_exception"
    if getattr(c, "rule_anchor", False):
        return "rule_anchor"
    return "corroborated"


def to_case(c, v=None, base_date: str = DEFAULT_BASE_DATE,
            engine: str = "endpoint", entity_kind: str = "user") -> CaseV1:
    """risk.EntityCase (+ triage.Verdict) -> CaseV1 with its playbooks'
    proposed actions attached."""
    case_id = content_id("c", engine, c.user_id, c.day)
    window = list(c.window or c.findings)
    fids = sorted_unique(finding_id(engine, f) for f in c.findings)
    techniques = sorted_unique(
        (f.sub_technique or f.technique) for f in c.findings)
    entity = EntityRef(entity_kind, c.user_id)
    verdict_v = to_verdict(v) if v is not None else None
    verdict_s = v.verdict if v is not None else "needs_human"
    auto_clear = v.auto_clear if v is not None else "not_attempted"
    pbs = select_playbooks(window, c.channels, bool(c.privileged),
                           verdict_s, auto_clear)
    actions = propose_actions(case_id, pbs, entity, verdict_s, auto_clear,
                              v.completion_record if v is not None else None)
    return CaseV1(
        case_id=case_id, engine=engine, entity=entity, day=c.day,
        date=day_to_date(c.day, base_date), risk=float(c.risk),
        families=sorted_unique(c.families), agents=sorted_unique(c.tactics),
        channels=sorted_unique(c.channels), techniques=techniques,
        finding_ids=fids, surfaced_via=surfaced_via(c),
        privileged=bool(c.privileged), critical=bool(c.critical),
        verdict=verdict_v, proposed_actions=actions)


def config_sha256(cfg: Config) -> str:
    """Canonical hash of every Config field."""
    return content_hash(cfg)


def thresholds_sha256() -> dict:
    """Hashes of the frozen threshold tables the engines read."""
    from . import agnostic
    from . import config as _c
    frozen = {k: getattr(_c, k) for k in sorted(dir(_c))
              if k.isupper() and not k.startswith("_")
              and isinstance(getattr(_c, k), (int, float, str, tuple, dict, frozenset, bool))}
    return {"config_constants": content_hash(frozen),
            "agnostic_thresh": agnostic._THRESH_SHA}


# --------------------------------------------------------------------------
# endpoint engine entry point
# --------------------------------------------------------------------------
def detect_records(records, registries: dict, cfg: Config = DEFAULT,
                   confirmed_bad: frozenset = frozenset(),
                   base_date: str = DEFAULT_BASE_DATE,
                   train_days: int | None = None,
                   train_start: int | None = None,
                   llm=None) -> RunOutputV1:
    """Run the endpoint engine on DayRecords and return versioned output.

    records: every DayRecord for the baseline window AND the scored days
    (cfg.train_start <= day < cfg.train_days trains; train_days <= day <
    cfg.n_days is scored). registries: the verification registries
    triage reads (see umbra_core.triage). confirmed_bad: analyst-confirmed
    malicious (entity, day) keys, excluded from every baseline. llm: an
    adapters.LLMProvider for the triage call (wrap it in RecordReplayLLM
    for replayable runs); None uses the deterministic stand-in."""
    from .pipeline import score_all
    run = score_all(records, registries, cfg, train_days=train_days,
                    train_start=train_start, confirmed_bad=confirmed_bad,
                    llm=llm)
    findings = []
    for key in sorted(run["findings_by_key"]):
        for f in run["findings_by_key"][key]:
            findings.append(to_finding(f, base_date=base_date))
    cases = tuple(to_case(c, v, base_date) for c, v in zip(run["cases"], run["verdicts"]))
    findings_t = tuple(findings)
    in_hash = content_hash({"records": [_record_view(r) for r in
                                        sorted(records, key=lambda r: (r.day, r.user_id))],
                            "registries": registries,
                            "confirmed_bad": sorted(confirmed_bad)})
    out_hash = content_hash({"findings": findings_t, "cases": cases})
    cfg_fit = run["cfg"]
    manifest = RunManifestV1(
        core_version=__version__, schema=SCHEMA_VERSION,
        config_version=cfg.version, config_sha256=config_sha256(cfg),
        thresholds_sha256=thresholds_sha256(),
        baseline_version=cfg_fit.baseline_version,
        prompt_versions={"triage_verdict": TRIAGE_PROMPT_VERSION,
                         "explain_case": EXPLAIN_PROMPT_VERSION,
                         "response": RESPONSE_VERSION},
        input_sha256=in_hash, output_sha256=out_hash,
        engines_run=("endpoint",))
    return RunOutputV1(findings=findings_t, cases=cases, manifest=manifest)


def _record_view(r) -> dict:
    """The core fields of a DayRecord (labels excluded even when the
    caller passes a harness record carrying them)."""
    import dataclasses
    from .records import DayRecord
    return {f.name: getattr(r, f.name) for f in dataclasses.fields(DayRecord)}

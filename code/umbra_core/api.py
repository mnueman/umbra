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

import re
from datetime import date, timedelta
from typing import TYPE_CHECKING, Iterable, Sequence

from . import __version__
from .config import DEFAULT, Config
from .response import RESPONSE_VERSION, propose_actions, select_playbooks
from .schemas import (SCHEMA_VERSION, CaseV1, EntityRef, FindingV1, RubricItem,
                      RunManifestV1, RunOutputV1, VerdictV1, content_hash,
                      content_id, sorted_unique)

if TYPE_CHECKING:  # annotations only; nothing imported at runtime
    from .adapters import ContextSource, LLMProvider
    from .detectors import Finding
    from .perim_assemble import PerimeterAssembler, PerimeterInputs
    from .perimeter import PFinding
    from .records import DayRecord
    from .risk import EntityCase
    from .triage import Verdict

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
def finding_id(engine: str, f: Finding) -> str:
    """Deterministic finding id from the finding's identity fields."""
    return content_id("f", engine, f.detector_id, f.user_id, f.day,
                      list(f.evidence_ids), f.sub_technique)


def to_finding(f: Finding, engine: str = "endpoint", entity_kind: str = "user",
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


def to_verdict(v: Verdict, explanation: str = "") -> VerdictV1:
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


def surfaced_via(c: EntityCase) -> str:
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


def to_case(c: EntityCase, v: Verdict | None = None, base_date: str = DEFAULT_BASE_DATE,
            engine: str = "endpoint", entity_kind: str = "user",
            watchlist: bool = False) -> CaseV1:
    """risk.EntityCase (+ triage.Verdict) -> CaseV1 with its playbooks'
    proposed actions attached. watchlist=True: a near-miss shadow entry
    (surfaced_via "watchlist", its own id prefix, NO proposed actions)."""
    case_id = content_id("w" if watchlist else "c", engine, c.user_id, c.day)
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
    actions = () if watchlist else propose_actions(
        case_id, pbs, entity, verdict_s, auto_clear,
        v.completion_record if v is not None else None)
    return CaseV1(
        case_id=case_id, engine=engine, entity=entity, day=c.day,
        date=day_to_date(c.day, base_date), risk=float(c.risk),
        families=sorted_unique(c.families), agents=sorted_unique(c.tactics),
        channels=sorted_unique(c.channels), techniques=techniques,
        finding_ids=fids, surfaced_via="watchlist" if watchlist else surfaced_via(c),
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
def detect_records(records: Sequence[DayRecord], registries: dict, cfg: Config = DEFAULT,
                   confirmed_bad: frozenset = frozenset(),
                   base_date: str = DEFAULT_BASE_DATE,
                   train_days: int | None = None,
                   train_start: int | None = None,
                   llm: LLMProvider | None = None) -> RunOutputV1:
    """Run the endpoint engine on DayRecords and return versioned output.

    records: every DayRecord for the baseline window AND the scored days
    (cfg.train_start <= day < cfg.train_days trains; train_days <= day <
    cfg.n_days is scored). registries: the verification registries
    triage reads (see umbra_core.triage). confirmed_bad: analyst-confirmed
    malicious (entity, day) keys, excluded from every baseline. llm: an
    adapters.LLMProvider for the triage call (wrap it in RecordReplayLLM
    for replayable runs); None uses the deterministic stand-in."""
    from .pipeline import score_all
    cfg = capability_gate(records, cfg, train_days)
    run = score_all(records, registries, cfg, train_days=train_days,
                    train_start=train_start, confirmed_bad=confirmed_bad,
                    llm=llm)
    findings = []
    for key in sorted(run["findings_by_key"]):
        for f in run["findings_by_key"][key]:
            # v14.3: the entity kind from the entity key (host:..., an IP, a
            # user); before, every endpoint finding and case said "user".
            findings.append(to_finding(f, entity_kind=entity_kind(f.user_id), base_date=base_date))
    cases = tuple(to_case(c, v, base_date, entity_kind=entity_kind(c.user_id))
                  for c, v in zip(run["cases"], run["verdicts"]))
    # schema 1.1.0 watchlist: the near-miss shadow queue (risk over the bar,
    # too few independent channels), never a case, never a playbook.
    case_keys = {(c.user_id, c.day) for c in run["cases"]}
    watch = tuple(to_case(c, v, base_date, entity_kind=entity_kind(c.user_id), watchlist=True)
                  for c, v in zip(run["shadow"], run["shadow_verdicts"])
                  if (c.user_id, c.day) not in case_keys)
    findings_t = tuple(findings)
    in_hash = content_hash({"records": [_record_view(r) for r in
                                        sorted(records, key=lambda r: (r.day, r.user_id))],
                            "registries": registries,
                            "confirmed_bad": sorted(confirmed_bad)})
    out_hash = content_hash({"findings": findings_t, "cases": cases, "watchlist": watch})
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
    return with_incidents(RunOutputV1(findings=findings_t, cases=cases, manifest=manifest,
                                      watchlist=watch), base_date)


def _empty_endpoint(cfg: Config) -> RunOutputV1:
    """v14: the endpoint part of a run whose events build no DayRecord (for
    example a batch of perimeter telemetry only). Before v14 an empty input
    crashed inside the isolation forest; now the endpoint engine simply
    does not run and engines_run says so."""
    manifest = RunManifestV1(
        core_version=__version__, schema=SCHEMA_VERSION,
        config_version=cfg.version, config_sha256=config_sha256(cfg),
        thresholds_sha256=thresholds_sha256(), baseline_version="none (no endpoint records)",
        prompt_versions={"triage_verdict": TRIAGE_PROMPT_VERSION,
                         "explain_case": EXPLAIN_PROMPT_VERSION,
                         "response": RESPONSE_VERSION},
        input_sha256=content_hash({"records": []}), output_sha256=content_hash({}),
        engines_run=())
    return RunOutputV1(findings=(), cases=(), manifest=manifest, watchlist=())


# --------------------------------------------------------------------------
# perimeter engine entry point (v14)
# --------------------------------------------------------------------------
_PERIM_KIND = {"net": "network", "dom": "domain", "snd": "sender", "acct": "account",
               "host": "host"}


def perimeter_entity(key: str) -> EntityRef:
    """Perimeter actor key ('net:a.b.c.0/24', 'dom:x.example', ...) ->
    EntityRef (network / domain / sender / account / host)."""
    kind, _, ident = key.partition(":")
    return EntityRef(_PERIM_KIND.get(kind, "unknown"), ident)


def _perim_fid(detector_id: str, key: str, day: int, sub: str) -> str:
    return content_id("f", "perimeter", detector_id, key, day, sub)


def to_perimeter_finding(f: PFinding, base_date: str = DEFAULT_BASE_DATE) -> FindingV1:
    """perimeter.PFinding -> FindingV1 (engine "perimeter")."""
    sub = f.sub or ""
    return FindingV1(
        finding_id=_perim_fid(f.detector_id, f.key, f.day, sub), engine="perimeter",
        detector_id=f.detector_id, family=f.family, channel=f.channel, agent=f.tactic,
        technique=sub.split(".")[0] if sub else "", sub_technique=sub if "." in sub else "",
        entity=perimeter_entity(f.key), day=int(f.day), date=day_to_date(f.day, base_date),
        pct=float(f.pct), raw=float(f.raw), weight=float(f.weight))


def perimeter_thresholds_sha256() -> str:
    """Hash of the perimeter engine's frozen gate and scoring constants."""
    from . import perimeter as P
    names = ("PERIM_GATE", "PERIM_GRID_HASH", "PERIMETER_COOCCURRENCE_SPAN_DAYS",
             "PERIMETER_CT_LEAD_DAYS", "PERIM_SPAN_GRID_HASH", "BASELINE_MIN_DAYS",
             "YOUNG_DOMAIN_DAYS", "WINDOW_DAYS", "HALF_LIFE_D", "MIN_PCT", "PACK_CAP",
             "NOVELTY_SD", "FLEET_PREVALENCE", "DHA_MIN_UNKNOWN", "QUEUE_MAX_WAIT",
             "PERIM_DAILY_BUDGET")
    return content_hash({n: getattr(P, n) for n in names})


def detect_perimeter(events: Iterable[dict] | PerimeterAssembler, base_date: str,
                     inputs: PerimeterInputs,
                     cfg: Config = DEFAULT) -> RunOutputV1:
    """Run the perimeter engine (Recon, Resource Development and the
    network subs of Initial Access, C2 and Exfiltration: 39 detectors) on
    normalised perimeter events and return versioned output.

    events: an iterable of perimeter events (the vocabulary in
    umbra_core.perim_assemble) covering the baseline window and the scored
    days, OR a PerimeterAssembler already fed day by day (for inputs too
    large to hold in memory; it must have been built with the same
    inputs). inputs: PerimeterInputs (org profile, service catalog, org
    registries). The engine's gate, budget and percentiles are its own
    frozen constants (perimeter_thresholds_sha256 in the manifest).

    Cases: one per actor per surfaced day inside the perimeter daily
    budget (8, of the team's 25), each with the code verdict from
    perimeter.explain (registry-bound benign explanations: authorised test
    tickets, the org's domain inventory) and the P0 playbook (enrich,
    snapshot, open case; tier 0 only). Auto-clear is disabled: a
    benign_explained verdict never closes a case."""
    from .perim_assemble import PERIM_ASSEMBLE_VERSION, PerimeterAssembler, assemble_perimeter
    from .perimeter import PERIM_GATE, build_cases, explain, score_findings, tactic_of
    if isinstance(events, PerimeterAssembler):
        if events.inputs != inputs:
            raise ValueError("the PerimeterAssembler was built with different PerimeterInputs")
        world = events.world()
    else:
        world = assemble_perimeter(events, base_date, inputs, cfg.train_days, cfg.n_days)
    pf = score_findings(world)
    raw_cases = build_cases(world, pf)
    lo, hi = int(world["train_days"]), int(world["n_days"])
    referenced = {(t[0], c["key"], t[3], t[1]) for c in raw_cases for t in c["findings"]}
    findings = []
    for key in sorted(pf):
        for f in pf[key]:
            if lo <= f.day < hi or (f.detector_id, f.key, f.day, f.sub) in referenced:
                findings.append(to_perimeter_finding(f, base_date))
    cases = []
    for c in raw_cases:
        ent = perimeter_entity(c["key"])
        cid = content_id("c", "perimeter", c["key"], c["day"])
        v = explain(c, world, None)
        verdict = VerdictV1(
            verdict=v["verdict"], confidence="high" if v["verdict"] == "benign_explained" else "medium",
            rubric=(), reason_code=v["reason"] or None, injection_flag=False,
            residual_risk=float(c["risk"]), auto_clear="disabled", explanation=v["reason"])
        cases.append(CaseV1(
            case_id=cid, engine="perimeter", entity=ent, day=int(c["day"]),
            date=day_to_date(c["day"], base_date), risk=float(c["risk"]),
            families=sorted_unique(c["families"]),
            agents=sorted_unique(tactic_of(s) for s in c["subs"]),
            channels=sorted_unique(c["channels"]), techniques=sorted_unique(c["subs"]),
            finding_ids=sorted_unique(_perim_fid(t[0], c["key"], t[3], t[1]) for t in c["findings"]),
            surfaced_via=("rule_anchor" if len(c["channels"]) < PERIM_GATE["min_channels"]
                          else "perimeter_span"),
            verdict=verdict,
            proposed_actions=propose_actions(cid, ("P0",), ent, v["verdict"], "disabled")))
    findings_t, cases_t = tuple(findings), tuple(cases)
    in_hash = content_hash({"records": [(r.key, r.day, sorted(r.f.items()), sorted(r.s.items()))
                                        for r in world["records"]],
                            "inputs": inputs.as_dict(), "train_days": lo, "n_days": hi})
    manifest = RunManifestV1(
        core_version=__version__, schema=SCHEMA_VERSION,
        config_version=cfg.version, config_sha256=config_sha256(cfg),
        thresholds_sha256={"perimeter": perimeter_thresholds_sha256()},
        baseline_version=f"perimeter train window days 0-{lo - 1}",
        prompt_versions={"perim_assemble": PERIM_ASSEMBLE_VERSION, "response": RESPONSE_VERSION},
        input_sha256=in_hash,
        output_sha256=content_hash({"findings": findings_t, "cases": cases_t}),
        engines_run=("perimeter",),
        notes=(f"perimeter records: {len(world['records'])}",))
    return with_incidents(RunOutputV1(findings=findings_t, cases=cases_t, manifest=manifest,
                                      watchlist=()), base_date)


AGNOSTIC_DAILY_BUDGET = 25   # v14 P-ALERTECON: no engine is uncapped (the endpoint value, not tuned)


def with_incidents(out: RunOutputV1, base_date: str = DEFAULT_BASE_DATE, *,
                   suppressions: Sequence = (), demoted_detectors: frozenset = frozenset(),
                   llm: LLMProvider | None = None) -> RunOutputV1:
    """v14 P-ALERTECON (PREREG-v14-ADDENDUM-16): attach the incidents built by
    umbra_core.alerting over every case of the run (deduplication, one global
    daily alert cap, suppressions from analyst dispositions, demoted
    detectors), and re-hash the output so the manifest covers them.

    llm: when given, every engine's cases first pass the one LLM review
    layer (umbra_core.llm_review): it can only escalate, never lower."""
    import dataclasses
    from .alerting import ALERTING_VERSION, build_incidents
    if llm is not None:
        from .llm_review import LLM_REVIEW_VERSION, review_cases
        cases, notes = review_cases(out, llm)
        m0 = out.manifest
        out = dataclasses.replace(out, cases=cases, manifest=dataclasses.replace(
            m0, notes=tuple(m0.notes) + notes,
            prompt_versions={**m0.prompt_versions, "llm_review": LLM_REVIEW_VERSION}))
    incidents = build_incidents(out.cases, base_date, findings={f.finding_id: f for f in out.findings},
                                suppressions=tuple(suppressions), demoted=frozenset(demoted_detectors))
    m = out.manifest
    manifest = dataclasses.replace(
        m, prompt_versions={**m.prompt_versions, "alerting": ALERTING_VERSION},
        output_sha256=content_hash({"findings": out.findings, "cases": out.cases,
                                    "watchlist": out.watchlist, "incidents": incidents}))
    return dataclasses.replace(out, incidents=incidents, manifest=manifest)


def _record_view(r) -> dict:
    """The core fields of a DayRecord (labels excluded even when the
    caller passes a harness record carrying them)."""
    import dataclasses
    from .records import DayRecord
    return {f.name: getattr(r, f.name) for f in dataclasses.fields(DayRecord)}


# --------------------------------------------------------------------------
# events entry point: OCSF events -> endpoint engine + agnostic engine
# --------------------------------------------------------------------------
_IP = re.compile(r"^[0-9a-fA-F:.]+$")


def entity_kind(entity_id: str) -> str:
    """user / host / ip from the entity key rule of assemble.entity_of."""
    if entity_id.startswith("host:"):
        return "host"
    if _IP.match(entity_id) and any(ch.isdigit() for ch in entity_id):
        return "ip"
    return "user" if entity_id and entity_id != "?" else "unknown"


def to_agnostic_finding(f: dict, base_date: str = DEFAULT_BASE_DATE) -> FindingV1:
    """agnostic engine finding dict -> FindingV1. Agnostic detectors are
    frozen-threshold rules: pct is 1.0 (the threshold was crossed) and
    raw carries the detector's own score."""
    sub = f["sub"] if f["sub"] not in ("none", "multi") else ""
    tech = sub.split(".")[0] if sub else ""
    fid = content_id("f", "agnostic", f["detector"], f["entity"], f["day"], sub,
                     f.get("evidence"))
    return FindingV1(
        finding_id=fid, engine="agnostic", detector_id=f["detector"],
        family=f["family"], channel=f["family"], agent=f["tactic"],
        technique=tech, sub_technique=sub if "." in sub else "",
        entity=EntityRef(entity_kind(f["entity"]), f["entity"]),
        day=date_to_day(f["day"], base_date), date=f["day"], pct=1.0,
        raw=float(f["score"]), weight=1.0, evidence_ids=())


def detect_events(events: list, base_date: str, registries: dict,
                  context: ContextSource | None = None, claims: dict | None = None,
                  health: dict | None = None, cfg: Config = DEFAULT,
                  confirmed_bad: frozenset = frozenset(),
                  llm: LLMProvider | None = None,
                  perimeter: PerimeterInputs | None = None,
                  suppressions: Sequence = (), demoted_detectors: frozenset = frozenset(),
                  perimeter_events: Iterable[dict] | PerimeterAssembler | None = None
                  ) -> RunOutputV1:
    """The full events path. events: normalised OCSF events covering the
    baseline window and the scored days (day index cfg.train_start to
    cfg.n_days - 1 counted from base_date, a Monday).

    Runs (1) the endpoint engine on DayRecords built by
    umbra_core.assemble (context, claims and the source-health feed are
    passed through; see that module for every rule), (2) the agnostic
    engine directly on the events, with only the detectors the events'
    measured attributes support (agnostic.match), and (3) when perimeter
    (PerimeterInputs) is given, the perimeter engine (detect_perimeter) on
    perimeter_events, or on events when perimeter_events is None.
    perimeter_events may be a fed PerimeterAssembler for inputs too large
    to hold in memory. Their findings and cases are merged into one
    RunOutputV1: endpoint, agnostic, perimeter. Without perimeter the
    perimeter engine adds nothing. Agnostic cases carry the code verdict
    of agnostic.verdict (v14.1; PREREG-v14-ADDENDUM-12). When the
    events build no endpoint record the endpoint engine does not run (an
    empty input used to crash it)."""
    from . import agnostic
    from .assemble import ASSEMBLE_VERSION, assemble, canonical_order
    from .sanitize import sanitize_events
    # v1.0 bulletproofing: one validation layer at the front door; a
    # well-formed event passes unchanged, malformed ones are repaired or
    # dropped and COUNTED in the manifest notes (never silently)
    events, san = sanitize_events(events)
    records = assemble(events, base_date, context=context, registries=registries,
                       claims=claims, health=health)
    if records:
        ep = detect_records(records, registries, cfg, confirmed_bad=confirmed_bad,
                            base_date=base_date, llm=llm)
    else:
        ep = _empty_endpoint(cfg)
    cap = agnostic.match(events)
    first = day_to_date(cfg.train_days, base_date)
    last = day_to_date(cfg.n_days - 1, base_date)
    af = [f for f in agnostic.run(events, first, cap["on"]) if f["day"] <= last]
    a_findings = tuple(to_agnostic_finding(f, base_date) for f in af)
    by_ent_day: dict = {}
    for f, fv in zip(af, a_findings):
        by_ent_day.setdefault((f["entity"], f["day"]), []).append(fv)
    a_cases = []
    for c in agnostic.cases(af):
        fs = by_ent_day[(c["entity"], c["day"])]
        ent = EntityRef(entity_kind(c["entity"]), c["entity"])
        cid = content_id("c", "agnostic", c["entity"], c["day"])
        day_idx = date_to_day(c["day"], base_date)
        risk = float(sum(f.raw for f in fs))
        av = agnostic.verdict(c, (registries or {}).get("change_tickets", frozenset()), day_idx)
        a_verdict = VerdictV1(
            verdict=av["verdict"], confidence=av["confidence"], rubric=(),
            reason_code=av["reason"], injection_flag=False, residual_risk=risk,
            auto_clear="disabled", explanation=av["reason"])
        acts = propose_actions(cid, ("P0",), ent, av["verdict"], "disabled")
        a_cases.append(CaseV1(
            case_id=cid, engine="agnostic", entity=ent,
            day=day_idx, date=c["day"],
            risk=risk, families=tuple(c["families"]),
            agents=sorted_unique(f.agent for f in fs),
            channels=tuple(c["families"]),
            techniques=sorted_unique(f.sub_technique or f.technique for f in fs
                                     if f.sub_technique or f.technique),
            finding_ids=sorted_unique(f.finding_id for f in fs),
            surfaced_via="agnostic_rule" if c["anchor"] == "rule" else "agnostic_corroborated",
            verdict=a_verdict, proposed_actions=acts))
    # v14 P-ALERTECON: agnostic daily case budget (highest risk first)
    per_day: dict = {}
    for c in sorted(a_cases, key=lambda c: (c.day, -c.risk, c.case_id)):
        per_day.setdefault(c.day, []).append(c)
    kept = [c for d in sorted(per_day) for c in per_day[d][:AGNOSTIC_DAILY_BUDGET]]
    a_dropped = len(a_cases) - len(kept)
    keep_ids = {c.case_id for c in kept}
    a_cases = [c for c in a_cases if c.case_id in keep_ids]
    findings = ep.findings + a_findings
    cases = ep.cases + tuple(a_cases)
    m = ep.manifest
    in_hash = content_hash({"events": [sorted(e.items()) for e in canonical_order(events)],
                            "registries": registries, "health": sorted(
                                (k, sorted(v.items())) for k, v in (health or {}).items()),
                            "confirmed_bad": sorted(confirmed_bad)})
    prompts = {**m.prompt_versions, "assemble": ASSEMBLE_VERSION, "agnostic": cap["version"],
               "agnostic_verdict": agnostic.AGNOSTIC_VERDICT_VERSION}
    thresholds = dict(m.thresholds_sha256)
    engines = (("endpoint",) if records else ()) + ("agnostic",)
    notes = (f"agnostic detectors on: {len(cap['on'])}, off: {len(cap['off'])}",
             f"agnostic cases over the daily budget ({AGNOSTIC_DAILY_BUDGET}): {a_dropped}")
    if san["output"] != san["input"] or san["repaired"]:
        notes += (f"input events: {san['input']}, dropped (no class / bad day / not a dict): "
                  f"{san['dropped_no_class']} / {san['dropped_bad_day']} / {san['not_a_dict']}, "
                  f"repaired: {san['repaired']}",)
    if perimeter is not None:
        po = detect_perimeter(events if perimeter_events is None else perimeter_events,
                              base_date, perimeter, cfg)
        findings = findings + po.findings
        cases = cases + po.cases
        prompts.update(po.manifest.prompt_versions)
        thresholds.update(po.manifest.thresholds_sha256)
        engines = engines + ("perimeter",)
        notes = notes + po.manifest.notes
        in_hash = content_hash({"events_and_registries": in_hash,
                                "perimeter": po.manifest.input_sha256})
    manifest = RunManifestV1(
        core_version=m.core_version, schema=m.schema,
        config_version=m.config_version, config_sha256=m.config_sha256,
        thresholds_sha256=thresholds, baseline_version=m.baseline_version,
        prompt_versions=prompts, input_sha256=in_hash,
        output_sha256=content_hash({"findings": findings, "cases": cases,
                                    "watchlist": ep.watchlist}),
        engines_run=engines, notes=notes)
    return with_incidents(RunOutputV1(findings=findings, cases=cases, manifest=manifest,
                                      watchlist=ep.watchlist), base_date,
                          suppressions=suppressions, demoted_detectors=demoted_detectors, llm=llm)


# --------------------------------------------------------------------------
# onboarding: one log source sample -> SourceManifestV1
# --------------------------------------------------------------------------
def _perimeter_tactic(d: dict) -> str:
    """Tactic of one perimeter detector: from its sub-technique when the
    sub does not depend on the record, else by channel (the same rule
    ocsf.perimeter_capability uses, so the two never disagree)."""
    from .perimeter import tactic_of
    try:
        return tactic_of(d["sub"](None, None))
    except Exception:  # noqa: BLE001 - sub depends on the record
        return ("Reconnaissance" if d["channel"] in ("net", "dns_auth")
                else "Resource Development")


def _agnostic_multi_tactics(name: str) -> set:
    """Tactics an agnostic "multi" detector can claim, read from its rule
    table (not copied)."""
    from . import agnostic
    if name == "DEVICE_CMD_RULE":
        return {t for _rx, _s, t in agnostic.DEVICE_CMD_RULES}
    if name == "API_SENSITIVE_RARE":
        return {t for _rx, _p, _s, t in agnostic.API_SENSITIVE}
    if name == "API_MASS_DESTROY":
        return {t for _s, t in agnostic.DESTROY_OPS.values()}
    return set()


def onboard_source(sample_text: str, source_id: str, *, mapping: dict | None = None,
                   approval: str | None = None, year: int = 2026) -> "SourceManifestV1":
    """The onboarding answer for one log source, measured from a sample.

    Known formats (the 15 built-in parsers in umbra_core.ocsf, detected per
    line) need no mapping. For an unknown format run infer.scan(sample,
    source_id), have a human review scan["mapping"], and pass it here with
    approval = its sha256: an LLM or heuristic may PROPOSE a field mapping,
    only a hash-approved one is applied (a mapping edited after approval
    is refused).

    Every detector of all three engines is listed with runnable True/False
    and, when False, exactly which event class or attribute is missing.
    agents_on are the tactics with >= 1 runnable detector; agents_off the
    tactics that have detectors but none runnable on this source;
    claimable the (tactic|sub-technique) pairs a runnable detector can
    emit. Deterministic: same sample (and mapping) -> same manifest bytes.
    """
    from . import agnostic, ocsf
    from .infer import apply_mapping
    from .perimeter import _det_table
    from .schemas import DetectorCapability, SourceManifestV1
    from .source_map import FIELD_MAP, capability_from
    if mapping is not None:
        if approval is None:
            raise ValueError("an inferred mapping needs approval=<its sha256>")
        lines = sample_text.splitlines()
        res = apply_mapping(lines, mapping, approval, year)
        if res.get("status") == "REFUSED":
            raise ValueError(f"mapping refused: {res.get('why')}")
        norm = {"events": res["events"], "formats": sorted(res["formats"]),
                "lines": int(res["lines"]), "unparsed_lines": list(res["unparsed_lines"])}
        fm_sha, approved = str(mapping.get("sha256", "")), True
    else:
        norm = ocsf.normalise(sample_text, year)
        fm_sha, approved = content_hash(FIELD_MAP), True   # built-in, code-reviewed
    prof = ocsf.profile(norm)
    classes = {int(c) for c in prof["classes"]}
    attrs = set(prof["attrs"])
    cap = capability_from(classes, attrs)
    perim = ocsf.perimeter_capability(classes, attrs)
    agn = agnostic.match(norm["events"])
    dets = []
    for d, v in sorted(cap["per_detector"].items()):
        dets.append(DetectorCapability(d, "endpoint", v["tactic"], bool(v["runnable"]),
                                       tuple(v["missing"])))
    need_of: dict = {}
    for key, ids in ocsf.PERIM_NEEDS.items():
        for i in ids:
            need_of.setdefault(i, []).append(key)
    on_p = set(perim["detectors"])
    for d in sorted(_det_table(), key=lambda x: x["id"]):
        dets.append(DetectorCapability(
            d["id"], "perimeter", _perimeter_tactic(d), d["id"] in on_p,
            () if d["id"] in on_p else tuple(sorted(need_of.get(d["id"], ["unmapped"])))))
    for name in sorted(agnostic.DETECTORS):
        dets.append(DetectorCapability(name, "agnostic", agnostic.DETECTORS[name]["tactic"],
                                       name in agn["on"], tuple(agn["off"].get(name, ()))))
    # Agents are the 15 ATT&CK tactics only. An agnostic detector labelled
    # "support" (corroboration only) belongs to no agent; one labelled
    # "multi" contributes the tactics of the rules in its table.
    from .config import TACTICS
    canon = {t for t, *_rest in TACTICS}

    def _agents(x) -> set:
        if x.engine == "agnostic" and x.agent == "multi":
            return {t for t in _agnostic_multi_tactics(x.detector_id) if t in canon}
        return {x.agent} & canon
    tactics_with = set().union(*(_agents(x) for x in dets))
    on = set().union(*(_agents(x) for x in dets if x.runnable))
    claim = set(ocsf.sub_capability(cap, classes)["supported"]) | set(agn["claimable_subs"])
    mapped = {c for c, _a, _n in FIELD_MAP.values() if isinstance(c, int)}
    return SourceManifestV1(
        source_id=source_id, formats=tuple(norm["formats"]), lines=int(norm["lines"]),
        unparsed_lines=len(norm["unparsed_lines"]),
        event_classes=dict(prof["classes"]), attributes=tuple(prof["attrs"]),
        entity_attributed_share=float(prof["entity_attributed_share"]),
        field_map_sha256=fm_sha, field_map_approved=approved,
        detectors=tuple(dets), agents_on=tuple(sorted(on)),
        agents_off=tuple(sorted(tactics_with - on)),
        claimable=tuple(sorted(claim)),
        collected_no_detector=tuple(str(c) for c in sorted(classes - mapped)))


def source_channels(records: Sequence[DayRecord], cfg: Config = DEFAULT,
                    train_days: int | None = None) -> frozenset:
    """P-AUTHGRAPH: corroboration channels this source can produce: the
    channel of every detector whose evidence fields are non-zero on at
    least one TRAINING-window record (a pure function of the records)."""
    from .detectors import CHANNEL, DETECTOR_ROOT_EVIDENCE
    hi = cfg.train_days if train_days is None else train_days
    train = [r for r in records if cfg.train_start <= r.day < hi]
    present = set()
    for r in train:
        for f in {f for fs in DETECTOR_ROOT_EVIDENCE.values() for f in fs} - present:
            if getattr(r, f, None):
                present.add(f)
    return frozenset(CHANNEL[d] for d, fs in DETECTOR_ROOT_EVIDENCE.items()
                     if d in CHANNEL and fs & present)


def capability_gate(records: Sequence[DayRecord], cfg: Config = DEFAULT,
                    train_days: int | None = None) -> Config:
    """P-AUTHGRAPH (PREREG-P-AUTHGRAPH C): a source that can only produce a
    few channels (e.g. authentication logs alone) cannot meet a fixed
    3-channel requirement however strong the evidence. The requirement
    becomes min(cfg.min_channels, max(2, channels the source can produce));
    two families are still required. A source with every channel (the
    synthetic world) keeps cfg unchanged (same object, same hash)."""
    import dataclasses
    n = len(source_channels(records, cfg, train_days))
    need = min(cfg.min_channels, max(2, n))
    return cfg if need == cfg.min_channels else dataclasses.replace(cfg, min_channels=need)

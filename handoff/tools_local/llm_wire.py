import pathlib
def edit(path, pairs):
    p = pathlib.Path(path); s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        assert s.count(old) == n, (path, old[:70], s.count(old)); s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")

edit("umbra_core/triage.py", [
("""def triage_case(case: EntityCase, rec: DayRecord, registries: dict,
                ctx: dict, cfg: Config = DEFAULT) -> Verdict:""",
"""BUNDLE_STR_CAP = 512   # characters kept from any one evidence string
TRIAGE_TASK = "triage_verdict"
TRIAGE_PROMPT_VERSION = "triage-rubric-v3"
TRIAGE_SCHEMA_VERSION = "triage-answer-v1"


def triage_bundle(case: EntityCase, rec: DayRecord, rubric: list) -> dict:
    \"\"\"The evidence an LLM triage call may read, built by code.

    Size capped (BUNDLE_STR_CAP per string, findings sorted and listed by
    id). Attacker-controllable strings (command line, user agent, process,
    destinations, API name) are wrapped as {"untrusted": value}: data,
    never instructions. The code verdict is NOT included, so the model
    gives an independent read; code keeps the decision (the conformance
    check forbids any downgrade).\"\"\"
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
    \"\"\"Ask an LLMProvider (umbra_core.adapters) the bounded triage
    question and return the outcome dict check_triage_conformance reads.
    Any exception, or an answer outside the allowed enums, becomes an
    'error' outcome with no verdict, which the conformance check
    escalates to a human.\"\"\"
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
                ctx: dict, cfg: Config = DEFAULT, llm=None) -> Verdict:""", 1),
("""    a SOAR action (see soar.llm_record_may_authorize).\"\"\"
    rubric = build_rubric(case, rec, registries)
    code_verdict = decide_verdict(case, rec, rubric, cfg)
    llm_outcome = simulate_llm_triage_call(case, rec, code_verdict)""",
"""    a SOAR action (see soar.llm_record_may_authorize).

    llm: an umbra_core.adapters.LLMProvider, or None for the
    deterministic stand-in (simulate_llm_triage_call), which every
    harness measurement uses.\"\"\"
    rubric = build_rubric(case, rec, registries)
    code_verdict = decide_verdict(case, rec, rubric, cfg)
    if llm is None:
        llm_outcome = simulate_llm_triage_call(case, rec, code_verdict)
    else:
        llm_outcome = llm_triage_outcome(llm, case, rec, rubric)""", 1),
])
edit("umbra_core/pipeline.py", [
("""              confirmed_bad: frozenset = frozenset()) -> dict:""",
"""              confirmed_bad: frozenset = frozenset(),
              llm=None) -> dict:""", 1),
("""        verdicts.append(triage_case(case, rec, registries, ctx, cfg_fit))""",
"""        verdicts.append(triage_case(case, rec, registries, ctx, cfg_fit, llm=llm))""", 1),
("""        shadow_verdicts.append(triage_case(case, rec, registries, sctx, cfg_fit))""",
"""        shadow_verdicts.append(triage_case(case, rec, registries, sctx, cfg_fit, llm=llm))""", 1),
])
edit("umbra_core/api.py", [
("""TRIAGE_PROMPT_VERSION = "triage-rubric-v3"
""", """from .triage import TRIAGE_PROMPT_VERSION  # noqa: E402
""", 1),
("""                   train_start: int | None = None) -> RunOutputV1:""",
"""                   train_start: int | None = None,
                   llm=None) -> RunOutputV1:""", 1),
("""    malicious (entity, day) keys, excluded from every baseline.\"\"\"""",
"""    malicious (entity, day) keys, excluded from every baseline. llm: an
    adapters.LLMProvider for the triage call (wrap it in RecordReplayLLM
    for replayable runs); None uses the deterministic stand-in.\"\"\"""", 1),
("""                    train_start=train_start, confirmed_bad=confirmed_bad)""",
"""                    train_start=train_start, confirmed_bad=confirmed_bad,
                    llm=llm)""", 1),
])
edit("umbra_core/schemas.py", [
("""AUTO_CLEAR = ("pass", "fail", "not_attempted")""",
 """AUTO_CLEAR = ("pass", "fail", "not_attempted", "disabled")""", 1),
])
print("ok")

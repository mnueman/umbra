"""umbra_platform.api: the platform's front door (library interface).

    list_packs()                       -> what can run, with versions
    run(packs, events, base_date, ...) -> RunOutputV1 (the tool's schema)

Packs today: "security" (endpoint + agnostic engines as the tool runs them,
perimeter part on the platform core). Its output must equal the tool's
api.detect_events for the same input (tests/test_platform_api.py).
"""
from __future__ import annotations

from typing import Iterable

from umbra_core import api as tool_api
from umbra_core.config import DEFAULT, Config
from umbra_core.schemas import (SCHEMA_VERSION, CaseV1, RunManifestV1, RunOutputV1, VerdictV1,
                                content_hash, content_id, sorted_unique)

from . import __version__
from .core import engine
from .packs.security import perimeter as security_perimeter


def list_packs() -> list[dict]:
    """Every pack this build can run."""
    pk = security_perimeter.pack()
    return [{"id": "security", "version": __version__,
             "parts": [{"id": "endpoint", "engine": "umbra_core (tool engine)"},
                       {"id": "agnostic", "engine": "umbra_core (tool engine)"},
                       {"id": pk.id, "engine": "umbra_platform.core", "version": pk.version,
                        "detectors": len(pk.detectors)}]}]


def _perimeter_output(events, base_date: str, inputs, cfg: Config) -> RunOutputV1:
    """The security pack's perimeter part on the platform core, converted to
    the tool's schemas exactly as the tool's detect_perimeter does."""
    from umbra_core.perim_assemble import PerimeterAssembler, assemble_perimeter
    from umbra_core.perimeter import PERIM_GATE, tactic_of
    if isinstance(events, PerimeterAssembler):
        if events.inputs != inputs:
            raise ValueError("the PerimeterAssembler was built with different PerimeterInputs")
        world = events.world()
    else:
        world = assemble_perimeter(events, base_date, inputs, cfg.train_days, cfg.n_days)
    pk = security_perimeter.pack()
    r = engine.run(pk, world)
    lo, hi = int(world["train_days"]), int(world["n_days"])
    referenced = {(t[0], c["key"], t[3], t[1]) for c in r["cases"] for t in c["findings"]}
    findings = []
    for key in sorted(r["findings"]):
        for f in r["findings"][key]:
            if lo <= f.day < hi or (f.detector_id, f.key, f.day, f.label) in referenced:
                findings.append(tool_api.FindingV1(
                    finding_id=tool_api._perim_fid(f.detector_id, f.key, f.day, f.label or ""),
                    engine="perimeter", detector_id=f.detector_id, family=f.family, channel=f.channel,
                    agent=f.group, technique=(f.label or "").split(".")[0] if f.label else "",
                    sub_technique=f.label if "." in (f.label or "") else "",
                    entity=tool_api.perimeter_entity(f.key), day=int(f.day),
                    date=tool_api.day_to_date(f.day, base_date), pct=float(f.pct), raw=float(f.raw),
                    weight=float(f.weight)))
    cases = []
    for c, v in zip(r["cases"], r["verdicts"]):
        ent = tool_api.perimeter_entity(c["key"])
        cid = content_id("c", "perimeter", c["key"], c["day"])
        verdict = VerdictV1(
            verdict=v["verdict"], confidence="high" if v["verdict"] == "benign_explained" else "medium",
            rubric=(), reason_code=v["reason"] or None, injection_flag=False,
            residual_risk=float(c["risk"]), auto_clear="disabled", explanation=v["reason"])
        cases.append(CaseV1(
            case_id=cid, engine="perimeter", entity=ent, day=int(c["day"]),
            date=tool_api.day_to_date(c["day"], base_date), risk=float(c["risk"]),
            families=sorted_unique(c["families"]), agents=sorted_unique(tactic_of(s) for s in c["subs"]),
            channels=sorted_unique(c["channels"]), techniques=sorted_unique(c["subs"]),
            finding_ids=sorted_unique(tool_api._perim_fid(t[0], c["key"], t[3], t[1]) for t in c["findings"]),
            surfaced_via=("rule_anchor" if len(c["channels"]) < PERIM_GATE["min_channels"] else "perimeter_span"),
            verdict=verdict,
            proposed_actions=tool_api.propose_actions(cid, ("P0",), ent, v["verdict"], "disabled")))
    findings_t, cases_t = tuple(findings), tuple(cases)
    in_hash = content_hash({"records": [(x.key, x.day, sorted(x.f.items()), sorted(x.s.items()))
                                        for x in world["records"]],
                            "inputs": inputs.as_dict(), "train_days": lo, "n_days": hi})
    from umbra_core.perim_assemble import PERIM_ASSEMBLE_VERSION
    manifest = RunManifestV1(
        core_version=tool_api.__version__, schema=SCHEMA_VERSION, config_version=cfg.version,
        config_sha256=tool_api.config_sha256(cfg),
        thresholds_sha256={"perimeter": tool_api.perimeter_thresholds_sha256()},
        baseline_version=f"perimeter train window days 0-{lo - 1}",
        prompt_versions={"perim_assemble": PERIM_ASSEMBLE_VERSION, "response": tool_api.RESPONSE_VERSION},
        input_sha256=in_hash, output_sha256=content_hash({"findings": findings_t, "cases": cases_t}),
        engines_run=("perimeter",), notes=(f"perimeter records: {len(world['records'])}",))
    return RunOutputV1(findings=findings_t, cases=cases_t, manifest=manifest, watchlist=())


def run(packs: Iterable[str], events: list, base_date: str, registries: dict | None = None, *,
        context=None, claims: dict | None = None, health: dict | None = None, cfg: Config = DEFAULT,
        confirmed_bad: frozenset = frozenset(), llm=None, perimeter=None,
        perimeter_events=None) -> RunOutputV1:
    """Run the named packs on one input. "security" = the endpoint and
    agnostic engines on events, plus the perimeter part (on the platform
    core) when PerimeterInputs are given. Unknown pack names raise."""
    packs = list(packs)
    unknown = [p for p in packs if p not in {x["id"] for x in list_packs()}]
    if unknown:
        raise ValueError(f"unknown packs {unknown}; available: {[x['id'] for x in list_packs()]}")
    out = tool_api.detect_events(events, base_date, registries or {}, context=context, claims=claims,
                                 health=health, cfg=cfg, confirmed_bad=confirmed_bad, llm=llm)
    if perimeter is None:
        return out
    po = _perimeter_output(events if perimeter_events is None else perimeter_events, base_date, perimeter, cfg)
    m = out.manifest
    findings, cases = out.findings + po.findings, out.cases + po.cases
    prompts = {**m.prompt_versions, **po.manifest.prompt_versions}
    thresholds = {**m.thresholds_sha256, **po.manifest.thresholds_sha256}
    manifest = RunManifestV1(
        core_version=m.core_version, schema=m.schema, config_version=m.config_version,
        config_sha256=m.config_sha256, thresholds_sha256=thresholds, baseline_version=m.baseline_version,
        prompt_versions=prompts,
        input_sha256=content_hash({"events_and_registries": m.input_sha256,
                                   "perimeter": po.manifest.input_sha256}),
        output_sha256=content_hash({"findings": findings, "cases": cases, "watchlist": out.watchlist}),
        engines_run=m.engines_run + ("perimeter",), notes=m.notes + po.manifest.notes)
    return RunOutputV1(findings=findings, cases=cases, manifest=manifest, watchlist=out.watchlist)

"""umbra_platform.api: the platform's front door (library interface).

    list_packs()                       -> what can run, with versions
    run(packs, events, base_date, ...) -> RunOutputV1 (the tool's schema)

Packs today:
  "security"    endpoint + agnostic engines as the tool runs them, perimeter
                part on the platform core. Its output equals the tool's
                api.detect_events for the same input (tests/test_platform_api.py).
  "reliability" the SRE pack (daily path) on the platform core, from daily
                per-service metric rollups (metrics_rows); see
                umbra_platform/packs/reliability/pack.py for the row fields.
"""
from __future__ import annotations

import dataclasses
from typing import Iterable

from umbra_core import api as tool_api
from umbra_core.config import DEFAULT, Config
from umbra_core.schemas import (SCHEMA_VERSION, CaseV1, EntityRef, FindingV1, RunManifestV1, RunOutputV1,
                                VerdictV1, content_hash, content_id, sorted_unique)

from . import __version__
from .core import engine
from .packs.code import pack as code_pack
from .packs.network import intake as network_intake
from .packs.network import pack as network_pack
from .packs.code import scanner as code_scanner
from .packs.reliability import pack as reliability_pack
from .packs.security import perimeter as security_perimeter

MAX_METRIC_ROWS = 1_000_000


def list_packs() -> list[dict]:
    """Every pack this build can run."""
    pk = security_perimeter.pack()
    rp = reliability_pack.pack()
    return [{"id": "security", "version": __version__,
             "parts": [{"id": "endpoint", "engine": "umbra_core (tool engine)"},
                       {"id": "agnostic", "engine": "umbra_core (tool engine)"},
                       {"id": pk.id, "engine": "umbra_platform.core", "version": pk.version,
                        "detectors": len(pk.detectors)}]},
            {"id": "reliability", "version": rp.version,
             "parts": [{"id": rp.id, "engine": "umbra_platform.core", "version": rp.version,
                        "detectors": len(rp.detectors)}],
             "input": "metrics_rows: one dict per service per day (see packs/reliability/pack.py)"},
            {"id": "code", "version": code_pack.PACK_VERSION,
             "parts": [{"id": "code", "engine": "umbra_platform.core", "version": code_pack.PACK_VERSION,
                        "detectors": len(code_pack.DETECTORS)}],
             "input": "changes: commits or PRs as generic JSON (see packs/code/scanner.py); optional "
                      "languages {repo: [profile, ...]} and sarif {change_id: SARIF 2.1.0}"},
            {"id": "network", "version": network_pack.PACK_VERSION,
             "parts": [{"id": "network", "engine": "umbra_platform.core", "version": network_pack.PACK_VERSION,
                        "detectors": len(network_pack.DETECTORS)}],
             "input": "network_sources: raw telemetry / device syslog / DNS logs in any format, each with "
                      "the mapping from scan_network_source and its sha256; optional maintenance [(device, day)]"}]


def _input_notes(world: dict) -> tuple:
    """v1.0: input dropped or repaired by the platform sanitizers, and
    detector values replaced because a record was malformed: counted in
    the manifest, never silent."""
    out = ()
    rep = {k: v for k, v in (world.get("input_report") or {}).items() if v}
    if rep:
        out += ("input sanitized: " + ", ".join(f"{k} {v}" for k, v in sorted(rep.items())),)
    errs = world.get("raw_errors") or {}
    if errs:
        out += ("detector values replaced (malformed records): "
                + ", ".join(f"{k} {v}" for k, v in sorted(errs.items())),)
    return out


def _language_notes(changes, languages) -> tuple:
    """v1.0: say which configured languages have no profile, and which file
    extensions no profile covers. Those files still get every language
    neutral signal (secrets, egress hosts, supply chain, behaviour, SARIF);
    only the per-language dangerous-call lists are missing. Add a profile
    JSON (umbra_platform/packs/code/profiles/) to cover them."""
    import posixpath
    from collections import Counter
    from .packs.code import scanner as S
    prof = S.load_profiles()
    known_ext = {e.lower() for p in prof.values() for e in p.get("extensions", [])}
    asked = sorted({lang for langs in (languages or {}).values() for lang in langs} - set(prof))
    exts = Counter()
    for ch in changes or ():
        for f in (ch.get("files") or []) if isinstance(ch, dict) else []:
            ext = posixpath.splitext(str(f.get("path", "")).lower())[1] if isinstance(f, dict) else ""
            if ext and ext not in known_ext and ext not in _NON_CODE_EXT:
                exts[ext] += 1
    out = ()
    if asked:
        out += (f"code: no language profile for {asked}; language-neutral signals only",)
    if exts:
        out += ("code: file types with no language profile (files changed): "
                + ", ".join(f"{e} {n}" for e, n in sorted(exts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]),)
    return out


_NON_CODE_EXT = frozenset((".md", ".txt", ".rst", ".json", ".yml", ".yaml", ".toml", ".lock", ".cfg", ".ini",
                           ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".csv", ".xml", ".html", ".css",
                           ".scss", ".gitignore", ".pdf", ".map", ".snap"))


def _code_output(changes: list, base_date: str, cfg: Config, languages=None, sarif=None) -> RunOutputV1:
    """The code and config review pack (PREREG-PLATFORM-P4) in the tool's
    schemas. Entity = author ("user"); techniques = the pack's labels."""
    from umbra_core.schemas import CaseV1, EntityRef, FindingV1, VerdictV1
    cp = code_pack.pack()
    world = code_pack.assemble(changes, base_date, languages=languages, sarif=sarif,
                               train_days=cfg.train_days, n_days=cfg.n_days)
    r = engine.run(cp, world)

    def fid(f):
        return content_id("f", "code", f.detector_id, f.key, f.day, f.label)
    lo, hi = int(world["train_days"]), int(world["n_days"])
    referenced = {(t[0], c["key"], t[3], t[1]) for c in r["cases"] + r["watchlist"] for t in c["findings"]}
    findings = tuple(
        FindingV1(finding_id=fid(f), engine="code", detector_id=f.detector_id, family=f.family, channel=f.channel,
                  agent=f.group, technique=f.label, sub_technique="", entity=EntityRef("user", f.key.split(":", 1)[1]),
                  day=int(f.day), date=tool_api.day_to_date(f.day, base_date), pct=float(f.pct), raw=float(f.raw),
                  weight=float(f.weight))
        for key in sorted(r["findings"]) for f in r["findings"][key]
        if lo <= f.day < hi or (f.detector_id, f.key, f.day, f.label) in referenced)

    def to_case(c, v, watch):
        ent = EntityRef("user", c["key"].split(":", 1)[1])
        cid = content_id("w" if watch else "c", "code", c["key"], c["day"])
        verdict = None if v is None else VerdictV1(
            verdict=v["verdict"], confidence="medium", rubric=(), reason_code=v["severity"], injection_flag=False,
            residual_risk=float(c["risk"]), auto_clear="disabled", explanation=v["severity"])
        return CaseV1(case_id=cid, engine="code", entity=ent, day=int(c["day"]),
                      date=tool_api.day_to_date(c["day"], base_date), risk=float(c["risk"]),
                      families=sorted_unique(c["families"]), agents=("Code review",),
                      channels=sorted_unique(c["channels"]), techniques=sorted_unique(c["subs"]),
                      finding_ids=sorted_unique(content_id("f", "code", t[0], c["key"], t[3], t[1]) for t in c["findings"]),
                      surfaced_via="watchlist" if watch else "corroborated", verdict=verdict,
                      proposed_actions=() if watch else tool_api.propose_actions(cid, ("P0",), ent, v["verdict"], "disabled"))
    cases = tuple(to_case(c, v, False) for c, v in zip(r["cases"], r["verdicts"]))
    watch = tuple(to_case(c, None, True) for c in r["watchlist"])
    manifest = RunManifestV1(
        core_version=tool_api.__version__, schema=SCHEMA_VERSION, config_version=cfg.version,
        config_sha256=tool_api.config_sha256(cfg), thresholds_sha256={"code": world["profiles_sha256"]},
        baseline_version=f"code train window days 0-{lo - 1}",
        prompt_versions={"code_pack": cp.version, "code_scanner": code_scanner.SCANNER_VERSION,
                         "response": tool_api.RESPONSE_VERSION},
        input_sha256=content_hash({"changes": changes, "languages": languages or {}, "sarif": sarif or {}}),
        output_sha256=content_hash({"findings": findings, "cases": cases, "watchlist": watch}),
        engines_run=("code",), notes=(f"code records: {len(world['records'])}",) + _input_notes(world) + _language_notes(changes, languages))
    return RunOutputV1(findings=findings, cases=cases, manifest=manifest, watchlist=watch)


def scan_network_source(text: str, source_name: str) -> dict:
    """Propose a field -> network role mapping for one raw source (telemetry,
    device syslog, DNS logs; any container). PREREG-PLATFORM-P6."""
    return network_intake.scan(text, source_name)


def _network_output(sources: list, base_date: str, cfg: Config, maintenance=()) -> RunOutputV1:
    """The network health pack (PREREG-PLATFORM-P6) in the tool's schemas."""
    got = network_intake.apply(list(sources), base_date)
    if got["refused"]:
        raise ValueError(f"network sources refused (approval is not the mapping's sha256): {got['refused']}")
    npk = network_pack.pack()
    world = network_pack.assemble(got["rows"], maintenance, train_days=cfg.train_days, n_days=cfg.n_days)
    r = engine.run(npk, world)
    lo, hi = int(world["train_days"]), int(world["n_days"])
    referenced = {(t[0], c["key"], t[3], t[1]) for c in r["cases"] + r["watchlist"] for t in c["findings"]}
    findings = tuple(
        FindingV1(finding_id=content_id("f", "network", f.detector_id, f.key, f.day, f.label), engine="network",
                  detector_id=f.detector_id, family=f.family, channel=f.channel, agent=f.group, technique=f.label,
                  sub_technique="", entity=EntityRef("host", f.key.split(":", 1)[1]), day=int(f.day),
                  date=tool_api.day_to_date(f.day, base_date), pct=float(f.pct), raw=float(f.raw), weight=float(f.weight))
        for key in sorted(r["findings"]) for f in r["findings"][key]
        if lo <= f.day < hi or (f.detector_id, f.key, f.day, f.label) in referenced)

    def to_case(c, v, watch):
        ent = EntityRef("host", c["key"].split(":", 1)[1])
        cid = content_id("w" if watch else "c", "network", c["key"], c["day"])
        verdict = None if v is None else VerdictV1(
            verdict=v["verdict"], confidence="medium", rubric=(), reason_code=v["severity"], injection_flag=False,
            residual_risk=float(c["risk"]), auto_clear="disabled", explanation=v["severity"])
        return CaseV1(case_id=cid, engine="network", entity=ent, day=int(c["day"]),
                      date=tool_api.day_to_date(c["day"], base_date), risk=float(c["risk"]),
                      families=sorted_unique(c["families"]), agents=("Network",), channels=sorted_unique(c["channels"]),
                      techniques=sorted_unique(c["subs"]),
                      finding_ids=sorted_unique(content_id("f", "network", t[0], c["key"], t[3], t[1]) for t in c["findings"]),
                      surfaced_via="watchlist" if watch else "corroborated", verdict=verdict,
                      proposed_actions=() if watch else tool_api.propose_actions(cid, ("P0",), ent, v["verdict"], "disabled"))
    cases = tuple(to_case(c, v, False) for c, v in zip(r["cases"], r["verdicts"]))
    watch = tuple(to_case(c, None, True) for c in r["watchlist"])
    manifest = RunManifestV1(
        core_version=tool_api.__version__, schema=SCHEMA_VERSION, config_version=cfg.version,
        config_sha256=tool_api.config_sha256(cfg), thresholds_sha256={"network": content_hash(npk.version)},
        baseline_version=f"network train window days 0-{lo - 1}",
        prompt_versions={"network_pack": npk.version, "network_intake": network_intake.INTAKE_VERSION,
                         "response": tool_api.RESPONSE_VERSION},
        input_sha256=content_hash({"rows": got["rows"], "maintenance": sorted(map(list, maintenance))}),
        output_sha256=content_hash({"findings": findings, "cases": cases, "watchlist": watch}),
        engines_run=("network",), notes=(f"network records: {len(world['records'])}",) + _input_notes(world))
    return RunOutputV1(findings=findings, cases=cases, manifest=manifest, watchlist=watch)


def scan_reliability_source(text: str, source_name: str, date_order: str | None = None) -> dict:
    """Propose a field -> SRE role mapping for one raw source (any container
    format); review it, then pass (text, mapping, mapping["sha256"]) in
    run(..., reliability_sources=[...]). PREREG-PLATFORM-P5. date_order
    ('mdy' / 'dmy') answers an undecidable slash-date order."""
    from .packs.reliability import intake
    return intake.scan(text, source_name, date_order=date_order)


def reliability_thresholds_sha256() -> str:
    """Hash of the reliability pack's detectors (ids, families, channels,
    weights, novelty), gate and scoring constants."""
    rp = reliability_pack.pack()
    dets = [(d.id, d.family, d.channel, d.weight, d.novelty, d.kinds) for d in rp.detectors]
    return content_hash({"version": rp.version, "detectors": dets, "gate": dataclasses.asdict(rp.gate),
                         "scoring": dataclasses.asdict(rp.scoring)})


def _reliability_output(rows: list, base_date: str, cfg: Config) -> RunOutputV1:
    """The reliability pack on the platform core, in the tool's schemas.
    Cases propose playbook P0 (enrich, snapshot, open case; tier 0); the
    verdict's reason_code carries the severity (page or ticket); auto-clear
    is disabled. Watchlist entries: id prefix "w", no actions."""
    if len(rows) > MAX_METRIC_ROWS:
        raise ValueError(f"too many metric rows ({len(rows)} > {MAX_METRIC_ROWS})")
    rp = reliability_pack.pack()
    world = reliability_pack.assemble(rows, cfg.train_days, cfg.n_days)
    r = engine.run(rp, world)

    def fid(f):
        return content_id("f", "reliability", f.detector_id, f.key, f.day, f.label)

    lo, hi = int(world["train_days"]), int(world["n_days"])
    referenced = {(t[0], c["key"], t[3], t[1]) for c in r["cases"] + r["watchlist"] for t in c["findings"]}
    findings = []
    for key in sorted(r["findings"]):
        for f in r["findings"][key]:
            if lo <= f.day < hi or (f.detector_id, f.key, f.day, f.label) in referenced:
                findings.append(FindingV1(
                    finding_id=fid(f), engine="reliability", detector_id=f.detector_id, family=f.family,
                    channel=f.channel, agent=f.group, technique=f.label, sub_technique="",
                    entity=EntityRef("service", f.key.split(":", 1)[1]), day=int(f.day),
                    date=tool_api.day_to_date(f.day, base_date), pct=float(f.pct), raw=float(f.raw),
                    weight=float(f.weight)))

    def to_case(c, v, watch: bool) -> CaseV1:
        ent = EntityRef("service", c["key"].split(":", 1)[1])
        cid = content_id("w" if watch else "c", "reliability", c["key"], c["day"])
        verdict = None
        if v is not None:
            verdict = VerdictV1(verdict=v["verdict"], confidence="medium", rubric=(), reason_code=v["severity"],
                                injection_flag=False, residual_risk=float(c["risk"]), auto_clear="disabled",
                                explanation=v["severity"])
        return CaseV1(
            case_id=cid, engine="reliability", entity=ent, day=int(c["day"]),
            date=tool_api.day_to_date(c["day"], base_date), risk=float(c["risk"]),
            families=sorted_unique(c["families"]), agents=("Reliability",),
            channels=sorted_unique(c["channels"]), techniques=sorted_unique(c["subs"]),
            finding_ids=sorted_unique(content_id("f", "reliability", t[0], c["key"], t[3], t[1])
                                      for t in c["findings"]),
            surfaced_via="watchlist" if watch else "corroborated", verdict=verdict,
            proposed_actions=() if watch else tool_api.propose_actions(cid, ("P0",), ent, v["verdict"], "disabled"))

    cases = tuple(to_case(c, v, False) for c, v in zip(r["cases"], r["verdicts"]))
    watch = tuple(to_case(c, None, True) for c in r["watchlist"])
    findings_t = tuple(findings)
    manifest = RunManifestV1(
        core_version=tool_api.__version__, schema=SCHEMA_VERSION, config_version=cfg.version,
        config_sha256=tool_api.config_sha256(cfg),
        thresholds_sha256={"reliability": reliability_thresholds_sha256()},
        baseline_version=f"reliability train window days 0-{lo - 1}",
        prompt_versions={"reliability_pack": rp.version, "response": tool_api.RESPONSE_VERSION},
        input_sha256=content_hash({"metrics_rows": sorted((sorted(x.items()) for x in rows), key=repr)}),
        output_sha256=content_hash({"findings": findings_t, "cases": cases, "watchlist": watch}),
        engines_run=("reliability",), notes=(f"reliability records: {len(world['records'])}",) + _input_notes(world))
    return RunOutputV1(findings=findings_t, cases=cases, manifest=manifest, watchlist=watch)


def _merge(a: RunOutputV1, b: RunOutputV1) -> RunOutputV1:
    """Two pack outputs as one run (a first)."""
    ma, mb = a.manifest, b.manifest
    findings, cases, watch = a.findings + b.findings, a.cases + b.cases, a.watchlist + b.watchlist
    manifest = RunManifestV1(
        core_version=ma.core_version, schema=ma.schema, config_version=ma.config_version,
        config_sha256=ma.config_sha256, thresholds_sha256={**ma.thresholds_sha256, **mb.thresholds_sha256},
        baseline_version=f"{ma.baseline_version}; {mb.baseline_version}",
        prompt_versions={**ma.prompt_versions, **mb.prompt_versions},
        input_sha256=content_hash({"a": ma.input_sha256, "b": mb.input_sha256}),
        output_sha256=content_hash({"findings": findings, "cases": cases, "watchlist": watch}),
        engines_run=ma.engines_run + mb.engines_run, notes=ma.notes + mb.notes)
    return RunOutputV1(findings=findings, cases=cases, manifest=manifest, watchlist=watch)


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
        perimeter_events=None, metrics_rows: list | None = None,
        suppressions=(), demoted_detectors: frozenset = frozenset(),
        reliability_sources: list | None = None, slos: dict | None = None,
        changes: list | None = None, languages: dict | None = None, sarif: dict | None = None,
        network_sources: list | None = None, maintenance=()) -> RunOutputV1:
    """Run the named packs on one input. "security" = the endpoint and
    agnostic engines on events, plus the perimeter part (on the platform
    core) when PerimeterInputs are given. "reliability" = the SRE pack on
    metrics_rows (required for it). Both: security first, then reliability,
    as one run. Unknown pack names raise.

    Every run ends in ONE alert economy over all packs' cases
    (umbra_core.alerting via tool_api.with_incidents): deduplicated
    incidents, one global daily cap shared by security and reliability,
    escalations, and the analyst-feedback inputs suppressions /
    demoted_detectors (INTEGRATION.md 5g)."""
    packs = list(dict.fromkeys(packs))
    known = {x["id"] for x in list_packs()}
    unknown = [p for p in packs if p not in known]
    if unknown or not packs:
        raise ValueError(f"unknown or no packs {unknown}; available: {sorted(known)}")
    rel = None
    if "reliability" in packs and metrics_rows is None and reliability_sources is not None:
        # P-RELAGN: raw logs from any source -> rollups, each source with the
        # mapping proposed by scan_reliability_source and its sha256 as approval
        from .packs.reliability import intake
        got = intake.apply(list(reliability_sources), base_date, slos=slos)
        if got["refused"]:
            raise ValueError(f"reliability sources refused (approval is not the mapping's sha256): {got['refused']}")
        metrics_rows = got["rows"]
    if "reliability" in packs:
        if metrics_rows is None:
            raise ValueError("the reliability pack needs metrics_rows (daily per-service rollups)")
        rel = _reliability_output(metrics_rows, base_date, cfg)
    code_out = None
    if "code" in packs:
        if changes is None:
            raise ValueError("the code pack needs changes (commits or pull requests as JSON)")
        code_out = _code_output(changes, base_date, cfg, languages=languages, sarif=sarif)
    net_out = None
    if "network" in packs:
        if network_sources is None:
            raise ValueError("the network pack needs network_sources (raw logs with approved mappings)")
        net_out = _network_output(network_sources, base_date, cfg, maintenance=maintenance)
    parts = []
    if "security" in packs:
        parts.append(_security(events, base_date, registries, context, claims, health, cfg, confirmed_bad, llm,
                               perimeter, perimeter_events))
    parts += [x for x in (rel, code_out, net_out) if x is not None]
    out = parts[0]
    for nxt in parts[1:]:
        out = _merge(out, nxt)
    return tool_api.with_incidents(out, base_date, suppressions=suppressions,
                                   demoted_detectors=demoted_detectors, llm=llm)


def _security(events, base_date, registries, context, claims, health, cfg, confirmed_bad, llm,
              perimeter, perimeter_events) -> RunOutputV1:
    """The security pack, exactly as the tool's detect_events computes it."""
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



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
    tactics_with = {x.agent for x in dets}
    on = {x.agent for x in dets if x.runnable}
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

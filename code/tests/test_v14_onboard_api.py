"""v14 api.onboard_source: one sample -> SourceManifestV1 (all 3 engines)."""
from pathlib import Path

import pytest

from umbra_core import agnostic, api, ocsf, schemas
from umbra_core.detectors import DETECTORS
from umbra_core.perimeter import _det_table

SAMPLES = Path(ocsf.__file__).parent / "samples"


@pytest.fixture(scope="module", params=sorted(ocsf.SAMPLES))
def sample(request):
    name = request.param
    return name, (SAMPLES / name).read_text(encoding="utf-8")


def test_manifest_lists_every_detector_of_every_engine_once(sample):
    name, text = sample
    m = api.onboard_source(text, name)
    seen = [(d.engine, d.detector_id) for d in m.detectors]
    assert len(seen) == len(set(seen))
    assert {i for e, i in seen if e == "endpoint"} == set(DETECTORS)
    assert {i for e, i in seen if e == "perimeter"} == {d["id"] for d in _det_table()}
    assert {i for e, i in seen if e == "agnostic"} == set(agnostic.DETECTORS)


def test_missing_fields_named_iff_not_runnable(sample):
    name, text = sample
    for d in api.onboard_source(text, name).detectors:
        assert bool(d.missing) == (not d.runnable), (name, d)


def _canon():
    from umbra_core.config import TACTICS
    return {t for t, *_ in TACTICS}


def test_agents_are_always_among_the_15_tactics(sample):
    """Agnostic detectors labelled "support" (corroboration only) or "multi"
    (per-rule tactics) must never appear as agents (a "16th agent" was
    reported before this fix)."""
    name, text = sample
    m = api.onboard_source(text, name)
    assert set(m.agents_on) <= _canon() and set(m.agents_off) <= _canon()
    assert not (set(m.agents_on) & set(m.agents_off))
    assert len(set(m.agents_on) | set(m.agents_off)) <= 15


def test_agents_on_come_from_runnable_detectors(sample):
    name, text = sample
    m = api.onboard_source(text, name)
    direct = {d.agent for d in m.detectors if d.runnable} & _canon()
    assert direct <= set(m.agents_on)
    from umbra_core.api import _agnostic_multi_tactics
    via_multi = set().union(*[_agnostic_multi_tactics(d.detector_id) for d in m.detectors
                              if d.runnable and d.engine == "agnostic" and d.agent == "multi"])
    assert set(m.agents_on) == direct | (via_multi & _canon())


def test_claims_only_from_runnable_detectors(sample):
    name, text = sample
    m = api.onboard_source(text, name)
    if not any(d.runnable for d in m.detectors):
        assert m.claimable == ()


def test_manifest_is_deterministic_and_canonical(sample):
    name, text = sample
    a, b = api.onboard_source(text, name), api.onboard_source(text, name)
    assert schemas.canonical_json(a) == schemas.canonical_json(b)
    assert a.manifest_sha256 == b.manifest_sha256


def test_cmdline_source_turns_on_the_depth4_rules():
    """A source with process command lines supports the depth4 detectors;
    the onboarding answer must say so (and claim their pairs)."""
    text = (SAMPLES / "win_events.xml").read_text(encoding="utf-8")
    m = api.onboard_source(text, "win")
    by = {(d.engine, d.detector_id): d for d in m.detectors}
    cmd_ok = by[("endpoint", "rule_interp_exec")].runnable
    for det in ("rule_discovery_cmd", "rule_lateral_cmd", "rule_collection_cmd", "rule_impact_cmd"):
        assert by[("endpoint", det)].runnable == cmd_ok
    if cmd_ok:
        assert any(c.startswith("Discovery|T1087") for c in m.claimable)


def test_network_only_source_does_not_claim_endpoint_pairs():
    text = (SAMPLES / "zeek_conn.log").read_text(encoding="utf-8")
    m = api.onboard_source(text, "zeek")
    ep = {d.detector_id for d in m.detectors if d.engine == "endpoint" and d.runnable}
    assert not ({"rule_discovery_cmd", "rule_interp_exec", "rule_cred_dump"} & ep)


# ---------------------------------------------------------- unknown formats
UNKNOWN = "\n".join(
    f"ts=2026-11-{d:02d}T10:0{i}:00Z actor=user{i} action=login result={'fail' if i % 3 else 'ok'} "
    f"src=10.0.0.{i} dst=10.0.1.{i}"
    for d in (2, 3) for i in range(1, 9))


def test_unknown_format_requires_the_hash_approved_mapping():
    from umbra_core import infer
    scan = infer.scan(UNKNOWN, "kvapp")
    mp = scan["mapping"]
    with pytest.raises(ValueError):
        api.onboard_source(UNKNOWN, "kvapp", mapping=mp)                 # no approval
    with pytest.raises(ValueError):
        api.onboard_source(UNKNOWN, "kvapp", mapping=mp, approval="0" * 64)
    m = api.onboard_source(UNKNOWN, "kvapp", mapping=mp, approval=mp["sha256"])
    assert m.field_map_sha256 == mp["sha256"] and m.field_map_approved
    assert m.formats and m.formats[0].startswith("inferred:")
    again = api.onboard_source(UNKNOWN, "kvapp", mapping=mp, approval=mp["sha256"])
    assert schemas.canonical_json(m) == schemas.canonical_json(again)


def test_edited_mapping_is_refused_even_with_the_old_approval():
    from umbra_core import infer
    mp = dict(infer.scan(UNKNOWN, "kvapp")["mapping"])
    approval = mp["sha256"]
    roles = dict(mp.get("roles", {}))
    if roles:
        k = sorted(roles)[0]
        roles[k] = "tampered_field"
        mp["roles"] = roles
    else:
        mp["source"] = "tampered"
    with pytest.raises(ValueError):
        api.onboard_source(UNKNOWN, "kvapp", mapping=mp, approval=approval)

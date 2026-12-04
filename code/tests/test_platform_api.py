"""Umbra Platform P1: the platform's front door gives exactly the tool's
answer. Same input -> the same canonical bytes as umbra_core.api."""
import json

import pytest

from umbra_core import api as tool_api
from umbra_core.perim_assemble import PerimeterAssembler
from umbra_core.schemas import canonical_json
from umbra_platform import api
from umbra_platform.__main__ import main as cli


@pytest.fixture(scope="module")
def perimeter_slice():
    from umbra_val.perimeter import generate_perimeter
    from umbra_val.render_perimeter import BASE_DATE, Renderer, perimeter_inputs
    w = generate_perimeter(20261130)
    links = {r.day for r in w["records"] if r.f.get("mail_linked_new_sender")}
    keys = {r.key for r in w["records"] if r.known_bad or (r.kind == "snd" and (r.day == 0 or r.day in links))}
    return BASE_DATE, perimeter_inputs(w), list(Renderer(w, only_keys=keys).days())


def test_list_packs_names_security_reliability_and_code():
    p = api.list_packs()
    assert [x["id"] for x in p] == ["security", "reliability", "code", "network"]   # P4, P6
    assert {x["id"] for x in p[0]["parts"]} == {"endpoint", "agnostic", "security.perimeter"}
    assert p[1]["parts"][0]["detectors"] == 10
    assert p[2]["parts"][0]["detectors"] == 14   # P4D adds C_BIDI


def test_unknown_pack_and_missing_rows_are_refused():
    with pytest.raises(ValueError):
        api.run(["networking"], [], "2026-11-02")
    with pytest.raises(ValueError):
        api.run(["reliability"], [], "2026-11-02")          # no metrics_rows


@pytest.fixture(scope="module")
def rel_rows():
    from platform_bench.reliability_world import generate
    return generate(20261224)[0]


def test_reliability_through_the_front_door_equals_the_engine(rel_rows):
    from umbra_core.schemas import validate_case
    from umbra_platform.core import engine
    from umbra_platform.packs.reliability import pack as rp
    out = api.run(["reliability"], [], "2026-11-02", metrics_rows=rel_rows)
    raw = engine.run(rp.pack(), rp.assemble(rel_rows))
    assert [(c.entity.id, c.day, c.risk) for c in out.cases] ==            [(c["key"][4:], c["day"], float(c["risk"])) for c in raw["cases"]]
    assert len(out.watchlist) == len(raw["watchlist"])
    assert all(validate_case(c) == [] for c in out.cases + out.watchlist)
    assert all(c.engine == "reliability" and c.entity.kind == "service" for c in out.cases)
    assert all(not w.proposed_actions and w.surfaced_via == "watchlist" for w in out.watchlist)
    assert out.manifest.engines_run == ("reliability",)
    again = api.run(["reliability"], [], "2026-11-02", metrics_rows=rel_rows)
    assert canonical_json(again) == canonical_json(out)


def test_security_and_reliability_in_one_run(rel_rows):
    both = api.run(["security", "reliability"], [], "2026-11-02", metrics_rows=rel_rows)
    rel = api.run(["reliability"], [], "2026-11-02", metrics_rows=rel_rows)
    assert both.manifest.engines_run == ("agnostic", "reliability")
    assert [c.case_id for c in both.cases if c.engine == "reliability"] == [c.case_id for c in rel.cases]


def test_platform_output_equals_the_tool_output_byte_for_byte(perimeter_slice):
    base, inputs, days = perimeter_slice
    def assembler():
        a = PerimeterAssembler(base, inputs)
        for d, evs in days:
            a.add_day(d, evs)
        return a
    tool = tool_api.detect_events([], base, {}, perimeter=inputs, perimeter_events=assembler())
    plat = api.run(["security"], [], base, {}, perimeter=inputs, perimeter_events=assembler())
    assert len(plat.cases) > 0
    assert canonical_json(plat) == canonical_json(tool)


def test_cli_packs_and_deterministic_run(tmp_path, capsys):
    assert cli(["packs"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["id"] == "security"
    ev = tmp_path / "e.jsonl"
    ev.write_text("", encoding="utf-8")
    o1, o2 = tmp_path / "a.json", tmp_path / "b.json"
    assert cli(["run", "--pack", "security", "--events", str(ev), "--base-date", "2026-11-02", "--out", str(o1)]) == 0
    assert cli(["run", "--pack", "security", "--events", str(ev), "--base-date", "2026-11-02", "--out", str(o2)]) == 0
    assert o1.read_bytes() == o2.read_bytes()


def test_cli_runs_the_reliability_pack(tmp_path, rel_rows):
    m = tmp_path / "m.jsonl"
    m.write_text("\n".join(json.dumps(r) for r in rel_rows) + "\n", encoding="utf-8")
    o = tmp_path / "o.json"
    assert cli(["run", "--pack", "reliability", "--metrics", str(m), "--base-date", "2026-11-02",
                "--out", str(o)]) == 0
    data = json.loads(o.read_text(encoding="utf-8"))
    assert data["manifest"]["engines_run"] == ["reliability"] and len(data["cases"]) == 14


def test_one_alert_economy_across_packs():
    """P-ALERTECON on the platform: incidents are built once over every
    pack's cases (one global cap); security-only equals the tool's own."""
    from umbra_core import alerting
    from umbra_core import api as tool_api
    from umbra_platform import api as P
    from platform_bench.reliability_world import generate
    rows, _labels, _tw = generate(20261233)
    rel = P.run(["reliability"], [], "2026-11-02", metrics_rows=rows)
    assert rel.incidents and {c for i in rel.incidents for c in i.case_ids} == {c.case_id for c in rel.cases}
    assert rel.manifest.prompt_versions["alerting"] == alerting.ALERTING_VERSION
    assert alerting.alert_summary(rel.incidents)["max_non_malicious_per_day"] <= alerting.DAILY_ALERT_BUDGET
    again = P.run(["reliability"], [], "2026-11-02", metrics_rows=rows)
    assert again.incidents == rel.incidents and again.manifest.output_sha256 == rel.manifest.output_sha256
    ev = []
    sec = P.run(["security"], ev, "2026-11-02")
    tool = tool_api.detect_events(ev, "2026-11-02", {})
    assert sec.incidents == tool.incidents and sec.manifest.output_sha256 == tool.manifest.output_sha256


def test_code_pack_through_the_front_door_and_shared_alert_layer():
    """P4: the code pack runs via api.run, alone or with another pack, and
    its cases flow into the one shared alert layer."""
    from umbra_platform import api as P
    from platform_bench.code_world import generate
    from umbra_core import alerting
    g = generate(20261311)
    a = P.run(["code"], [], g["base_date"], changes=g["changes"], languages=g["languages"], sarif=g["sarif"])
    assert a.cases and all(c.engine == "code" for c in a.cases)
    assert a.incidents and alerting.alert_summary(a.incidents)["max_non_malicious_per_day"] <= 10
    b = P.run(["code"], [], g["base_date"], changes=g["changes"], languages=g["languages"], sarif=g["sarif"])
    assert a.manifest.output_sha256 == b.manifest.output_sha256
    from platform_bench.reliability_world import generate as rgen
    rows = rgen(20261233)[0]
    both = P.run(["reliability", "code"], [], "2026-11-02", metrics_rows=rows, changes=g["changes"],
                 languages=g["languages"], sarif=g["sarif"])
    assert {c.engine for c in both.cases} == {"reliability", "code"}
    assert {e for i in both.incidents for e in i.engines} == {"reliability", "code"}


def test_all_four_groups_in_one_run_share_one_alert_layer():
    """P6: security, reliability, code and network run together; their cases
    land in ONE incident set under ONE global cap."""
    from umbra_platform import api as P
    from umbra_core import alerting
    from platform_bench.net_world import generate as ngen
    from platform_bench import net_render as NR
    from platform_bench.code_world import generate as cgen
    from platform_bench.reliability_world import generate as rgen
    g = ngen(20261411)
    rr = NR.render(g["rows"], "csv")
    srcs = []
    for name in ("telemetry", "events"):
        m = P.scan_network_source(rr[name], name)
        srcs.append((rr[name], m, m["sha256"]))
    c = cgen(20261311)
    out = P.run(["security", "reliability", "code", "network"], [], NR.BASE_DATE, metrics_rows=rgen(20261233)[0],
                changes=c["changes"], languages=c["languages"], sarif=c["sarif"], network_sources=srcs,
                maintenance=g["maintenance"])
    engines = {x.engine for x in out.cases}
    assert {"reliability", "code", "network"} <= engines
    s = alerting.alert_summary(out.incidents)
    assert s["max_non_malicious_per_day"] <= alerting.DAILY_ALERT_BUDGET
    assert {e for i in out.incidents for e in i.engines} >= {"reliability", "code", "network"}

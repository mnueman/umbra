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


def test_list_packs_names_security_and_its_engines():
    p = api.list_packs()
    assert [x["id"] for x in p] == ["security"]
    assert {x["id"] for x in p[0]["parts"]} == {"endpoint", "agnostic", "security.perimeter"}


def test_unknown_pack_is_refused():
    with pytest.raises(ValueError):
        api.run(["reliability"], [], "2026-11-02")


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

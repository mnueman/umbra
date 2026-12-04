"""Umbra Platform P0 (PREREG-PLATFORM-P0): the domain-neutral core, running
the security perimeter pack, reproduces the tool's perimeter engine
exactly. Full measurement on five worlds: tools/platform_p0_parity.py."""
import pytest

from umbra_core import perimeter as P
from umbra_platform.core import engine
from umbra_platform.core.spec import GateSpec
from umbra_platform.packs.security import perimeter as SP


@pytest.fixture(scope="module")
def world():
    from umbra_val.perimeter import generate_perimeter
    return generate_perimeter(20261130)


def test_core_reproduces_the_tool_perimeter_engine(world):
    tf = P.score_findings(world)
    tc = P.build_cases(world, tf)
    r = engine.run(SP.pack(), SP.prepare(world))
    assert {k: [(f.detector_id, f.sub, f.pct, f.raw) for f in v] for k, v in tf.items()} == \
           {k: [(f.detector_id, f.label, f.pct, f.raw) for f in v] for k, v in r["findings"].items()}
    assert r["cases"] == tc
    assert r["verdicts"] == [P.explain(c, world, None) for c in tc]


def test_core_imports_nothing_domain_specific():
    import ast
    import pathlib
    for f in pathlib.Path(engine.__file__).parent.glob("*.py"):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        mods = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {
            a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        assert not any(m.startswith(("umbra_core", "umbra_val", "umbra_platform.packs")) for m in mods), f


def test_span_and_lead_generic():
    from umbra_platform.core.spec import Finding
    g = GateSpec(t_surface=0, min_channels=2, channel_min_pct=0.95, span_days=3, lead_days=(("ct", 6),))
    mk = lambda ch, d: Finding("D", "F", ch, "g", "l", 0.99, 1.0, d, "k", 1.0)
    assert engine.span_channels([mk("mail", 10), mk("proxy", 20)], g) == {"mail"}
    assert engine.span_channels([mk("ct", 10), mk("proxy", 19)], g) == {"ct", "proxy"}   # CT leads by up to 6
    assert engine.span_channels([mk("proxy", 10), mk("ct", 19)], g) == {"ct"}             # never trails

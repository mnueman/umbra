"""Bulletproofing (v1.0), platform part: SRE, network and code packs,
their intakes, SARIF and the platform run on hostile input. Never crash."""
import random

import pytest

from test_bulletproof_unknown_logs import CORPUS, SEED


def _garbage_values(rng):
    return rng.choice([None, "", "x" * 10000, -1, 1e308, float("nan"), [], {}, True, "2026/99/99", "\x00"])


def test_platform_packs_never_crash_on_hostile_structured_input():
    from umbra_platform.core import engine
    from umbra_platform.packs.code import pack as code_pack
    from umbra_platform.packs.network import pack as net_pack
    from umbra_platform.packs.reliability import pack as rel_pack
    rng = random.Random(SEED)
    changes = [
        {"id": "a", "author": "x", "time": "2026-12-01T10:00:00Z", "files": None},
        {"id": "b", "author": None, "time": "not a time", "files": [{"path": None, "added": "notalist"}]},
        {"id": "c", "author": "y", "time": "2026-12-01T11:00:00Z",
         "files": [{"path": "a.py", "added": [None, 5, "eval(x)"], "removed": None, "status": 7}]},
        {"author": "z"}, "not a dict",
    ]
    w = code_pack.assemble(changes, "2026-11-02")
    engine.run(code_pack.pack(), w)
    rows = [{"service": "s", "day": d, "requests": _garbage_values(rng), "errors": _garbage_values(rng),
             "p99_ms": _garbage_values(rng), "mem_max_mb": _garbage_values(rng)} for d in range(40)]
    rows += [{"day": 3}, {"service": "t"}, "not a dict", {"service": "u", "day": "x"}]
    engine.run(rel_pack.pack(), rel_pack.assemble(rows))
    nrows = [{"device": "d", "day": d, "err_ratio": _garbage_values(rng), "flaps": _garbage_values(rng),
              "util_p95": _garbage_values(rng)} for d in range(40)] + [{"device": None}, 7]
    engine.run(net_pack.pack(), net_pack.assemble(nrows))


@pytest.mark.parametrize("i", range(0, len(CORPUS), 3))
def test_sre_and_network_intakes_never_crash(i):
    from umbra_platform import api as papi
    from umbra_platform.packs.network import intake as NI
    from umbra_platform.packs.reliability import intake as RI
    text = CORPUS[i]
    sr = papi.scan_reliability_source(text, f"r{i}")
    assert sr == papi.scan_reliability_source(text, f"r{i}")          # deterministic
    rm = sr.get("mapping", sr)
    RI.apply([(text, rm, rm.get("sha256"))], "2026-10-26")
    nm = NI.scan(text, f"n{i}")
    nm = nm.get("mapping", nm)
    NI.apply([(text, nm, nm.get("sha256"))], "2026-10-26")


@pytest.mark.parametrize("blob", ["", "{", "[]", "null", '{"runs": 5}', '{"runs": [{"results": "x"}]}',
                                  '{"runs": [{"results": [{"locations": [null]}]}]}', "x" * 5000])
def test_sarif_parse_never_crashes(blob):
    from umbra_platform.packs.code import sarif
    try:
        out = sarif.parse(blob)
    except ValueError:
        return                    # documented: invalid JSON is refused, not crashed on
    assert isinstance(out, list)


def test_platform_run_survives_self_hashed_hostile_mappings():
    """A mapping whose sha256 matches itself but is missing every field
    (an integration bug, or a hostile caller) is refused or ignored,
    never a crash; same for garbage maintenance and events."""
    from umbra_platform import api as papi
    from umbra_platform.packs.reliability import intake as RI
    for m in ({}, {"roles": None}, {"roles": {}, "kinds": None, "container": 7}, {"source": [1]}):
        m = dict(m)
        m["sha256"] = RI.mapping_hash(m)
        papi.run(["security", "reliability"], [{"junk": 1}, "x"], "2026-10-26", {},
                 metrics_rows=[{"service": "s", "day": 1, "requests": "many"}])
        for pk, kw in (("reliability", {"reliability_sources": [("a,b\n1,2\n", m, m["sha256"])]}),
                       ("network", {"network_sources": [("a,b\n1,2\n", m, m["sha256"])],
                                    "maintenance": [(None,), ("d", "x")]})):
            with pytest.raises(ValueError, match="refused"):      # a clear refusal, never a crash
                papi.run([pk], [], "2026-10-26", {}, **kw)

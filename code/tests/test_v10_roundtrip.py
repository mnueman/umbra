"""v10: raw round-trip parity. Scored-world, depth-world and Impair-world
records rendered as raw ECS JSON lines, re-ingested by ocsf.normalise
and aggregated, must give back the fields and rule hits the scored
pipeline reads. Invariants, not tuned numbers."""

from umbra_val.config import DEFAULT
from umbra_val.exec_cred import depth_world
from umbra_val.generate import generate
from umbra_val.impair import impair_world
from umbra_val.roundtrip import ROUNDTRIP_FIELDS, parity, render_ecs


def test_scored_world_fields_round_trip_exactly():
    _e, recs, _r = generate(DEFAULT)
    test = [r for r in recs if r.day >= DEFAULT.train_days]
    sel = [r for r in test if r.known_bad] + [r for r in test if not r.known_bad][:150]
    p = parity(sel)
    assert p["unparsed"] == 0
    for f in ROUNDTRIP_FIELDS:
        assert p["per_field_match"][f] == p["entity_days"], f


def test_depth_and_impair_rule_hits_round_trip():
    d, _r, inj, _c = depth_world(DEFAULT)
    keys = {(u, day) for u, day, *_ in inj}
    p = parity([r for r in d if (r.user_id, r.day) in keys])
    assert p["rule_days"] == len(keys) and p["rule_match"] == p["rule_days"]
    i, _r2, inj2, tw2, _c2 = impair_world(DEFAULT)
    keys2 = {(u, day) for u, day, *_ in inj2}
    twins = {(u, day) for u, day, *_ in tw2}
    p2 = parity([r for r in i if (r.user_id, r.day) in keys2 | twins])
    assert p2["rule_match"] == p2["rule_days"] == len(keys2)  # twins add no rule day


def test_render_is_deterministic():
    _e, recs, _r = generate(DEFAULT)
    r = next(x for x in recs if x.known_bad)
    assert render_ecs(r) == render_ecs(r)


def test_process_access_is_not_an_execution():
    from umbra_val.ocsf import aggregate, normalise
    line = ('{"@timestamp": "2026-12-01T10:00:00Z", "event": {"code": "10"}, "user": {"name": "a"}, '
            '"winlog": {"event_data": {"SourceImage": "C:\\\\x\\\\p.exe", "TargetImage": "C:\\\\Windows\\\\System32\\\\lsass.exe"}}}')
    agg = aggregate(normalise(line)["events"])
    assert agg == {"a|2026-12-01": {"lsass_access": 1}}

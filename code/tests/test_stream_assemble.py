"""P-STREAM: the streaming EndpointAssembler (one day at a time, bounded
memory) gives records identical to one batch assemble() over all events,
on the synthetic world rendered as OCSF events (60 days, every event
class the assembler reads)."""
from collections import defaultdict

import pytest

from umbra_core.assemble import EndpointAssembler, assemble

BASE = "2026-11-02"


@pytest.fixture(scope="module")
def world_events():
    from umbra_val.config import DEFAULT
    from umbra_val.generate import generate
    from umbra_val.render_ocsf import render_all
    _e, recs, regs = generate(DEFAULT)
    keep = sorted({r.user_id for r in recs})[:40]          # 40 entities x 60 days: fast, every class
    recs = [r for r in recs if r.user_id in set(keep)]
    return render_all(recs, BASE), regs


def test_streaming_matches_batch_on_the_rendered_world(world_events):
    evs, regs = world_events
    assert len(evs) > 10_000
    batch = assemble(evs, BASE, registries=regs)
    by_day = defaultdict(list)
    for e in evs:
        by_day[e["day"]].append(e)
    s = EndpointAssembler(BASE, registries=regs)
    for d in sorted(by_day):
        s.add_day(by_day[d])
    assert len(s.records) == len(batch)
    assert s.records == batch


def _ev(day, n):
    return {"day": day, "class_uid": 3002, "user": "a", "line": n, "source_format": "t", "status": "success"}


def test_days_must_be_in_order_and_single():
    s = EndpointAssembler(BASE)
    with pytest.raises(ValueError):
        s.add_day([_ev("2026-12-01", 1), _ev("2026-12-02", 2)])
    s.add_day([_ev("2026-12-02", 1)])
    with pytest.raises(ValueError):
        s.add_day([_ev("2026-12-01", 2)])

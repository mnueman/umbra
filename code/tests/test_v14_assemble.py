"""v14 assembler (OCSF events -> DayRecords) and the events entry point."""
import random

import pytest

from umbra_core import api, schemas
from umbra_core.adapters import EntityContext, StaticContextSource
from umbra_core.assemble import HEALTH_FIELDS, NOT_DERIVED, assemble

MON = "2026-11-02"


def _ev(cls, user, day, line, **kw):
    e = {"class_uid": cls, "source_format": "t", "line": line, "user": user, "day": day}
    e.update(kw)
    return e


def test_base_date_must_be_a_monday():
    with pytest.raises(ValueError):
        assemble([], "2026-11-01")
    assert assemble([], MON) == []


def test_health_rejects_non_health_fields():
    with pytest.raises(ValueError):
        assemble([], MON, health={("u", 0): {"failed_logons": 3}})


def test_health_fields_and_not_derived_are_disjoint_from_counts():
    assert "failed_logons" not in HEALTH_FIELDS
    assert "new_country" in NOT_DERIVED


def test_counts_and_day_index():
    evs = [_ev(3002, "alice", "2026-11-03", 1, status="success", logon_type="2", host="h1"),
           _ev(3002, "alice", "2026-11-03", 2, status="failure", logon_type="3"),
           _ev(3002, "alice", "2026-11-03", 3, status="success", logon_type="10", host="h1"),
           _ev(1007, "alice", "2026-11-03", 4, activity="launch", process="powershell.exe",
               cmd_line="powershell.exe -c x")]
    (r,) = assemble(evs, MON)
    assert (r.user_id, r.day) == ("alice", 1)
    assert (r.logons, r.failed_logons, r.rdp_logons) == (1, 1, 1)
    assert (r.proc_execs, r.powershell, r.process) == (1, 1, "powershell.exe")
    assert r.distinct_hosts == 1 and r.dest_host == "h1"


def test_first_seen_flags_come_from_history_not_chance():
    evs = []
    for i, d in enumerate(("2026-11-02", "2026-11-03")):
        evs.append(_ev(1007, "bob", d, 10 * i + 1, activity="launch", process="cmd.exe",
                       cmd_line="cmd.exe /c backup"))
        evs.append(_ev(4001, "bob", d, 10 * i + 2, dst_ip="203.0.113.5", bytes_out=10))
    r0, r1 = assemble(evs, MON)
    assert r0.cmdline_seen_before is False and r1.cmdline_seen_before is True
    assert r0.new_egress_dest is True and r1.new_egress_dest is False


def test_cmdline_history_drives_the_first_seen_gate():
    from umbra_core.detectors import _cmdline_first_seen
    evs = [_ev(1007, "c", d, n, activity="launch", process="svchost.exe",
               cmd_line="svchost.exe -k netsvcs")
           for n, d in enumerate(("2026-11-02", "2026-11-03"), 1)]
    r0, r1 = assemble(evs, MON)
    assert _cmdline_first_seen(r0) is True      # first time
    assert _cmdline_first_seen(r1) is False     # seen yesterday, not first-seen


def test_rarest_value_is_notable_and_intel_wins():
    evs = [_ev(4001, "d", "2026-11-02", 1, dst_ip="198.51.100.1", bytes_out=1),
           _ev(4001, "d", "2026-11-03", 2, dst_ip="198.51.100.1", bytes_out=1),
           _ev(4001, "d", "2026-11-03", 3, dst_ip="198.51.100.9", bytes_out=1),
           _ev(4001, "d", "2026-11-03", 4, dst_ip="185.220.101.47", bytes_out=1)]
    _r0, r1 = assemble(evs, MON)
    assert r1.egress_dest == "185.220.101.47"   # both unseen: lexicographic tie-break
    _r0, r1 = assemble(evs, MON, registries={"intel_dests": {"185.220.101.47"}})
    assert r1.egress_dest == "185.220.101.47" and r1.intel_hit


def test_registry_lookups_and_context():
    evs = [_ev(3002, "e", "2026-11-02", 1, status="success", logon_type="2", host="srv1"),
           _ev(1007, "e", "2026-11-02", 2, activity="launch", process="psexec.exe", cmd_line="psexec.exe")]
    (r,) = assemble(evs, MON, context=StaticContextSource({"e": EntityContext(3, True, False)}),
                    registries={"change_tickets": {("srv1", 0)}, "approved_tools": {"psexec.exe"}},
                    claims={("e", 0): "change_ticket"})
    assert r.change_ticket and r.approved_tool and r.benign_change == "change_ticket"
    assert (r.team, r.privileged, r.critical) == (3, True, False)


def test_order_independent():
    evs = [_ev(c, u, d, n, activity="launch", process=p, cmd_line=p, dst_ip=ip, bytes_out=5,
               status="success", logon_type="2", host=h)
           for n, (c, u, d, p, ip, h) in enumerate([
               (1007, "a", "2026-11-02", "x.exe", "", ""), (4001, "a", "2026-11-02", "", "1.2.3.4", ""),
               (3002, "b", "2026-11-03", "", "", "h9"), (1007, "b", "2026-11-04", "y.exe", "", "")], 1)]
    base = assemble(evs, MON)
    for s in (1, 2, 3):
        ev = list(evs)
        random.Random(s).shuffle(ev)
        assert assemble(ev, MON) == base


# ---------------------------------------------------------------- end to end
@pytest.fixture(scope="module")
def slice_world():
    from umbra_val.config import DEFAULT
    from umbra_val.generate import generate
    from umbra_val.render_ocsf import render_all
    _e, recs, regs = generate(DEFAULT)
    users = sorted({r.user_id for r in recs})[:25]
    recs = [r for r in recs if r.user_id in users]
    ctx = StaticContextSource({r.user_id: EntityContext(r.team, r.privileged, r.critical) for r in recs})
    health = {(r.user_id, r.day): {f: getattr(r, f) for f in HEALTH_FIELDS} for r in recs}
    return render_all(recs, MON), regs, ctx, health, DEFAULT


def test_detect_events_is_deterministic_and_valid(slice_world):
    events, regs, ctx, health, cfg = slice_world
    a = api.detect_events(events, MON, regs, context=ctx, health=health, cfg=cfg)
    b = api.detect_events(list(reversed(events)), MON, regs, context=ctx, health=health, cfg=cfg)
    assert schemas.canonical_json(a) == schemas.canonical_json(b)
    assert a.manifest.engines_run == ("endpoint", "agnostic")
    assert a.manifest.input_sha256 == b.manifest.input_sha256
    for c in a.cases:
        assert schemas.validate_case(c) == [], c.case_id
    ids = {f.finding_id for f in a.findings}
    assert all(set(c.finding_ids) <= ids for c in a.cases)
    assert any(c.engine == "endpoint" for c in a.cases)

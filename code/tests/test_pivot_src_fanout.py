"""P-PIVOT: a source host that starts serving many accounts it never
served before (credential reuse / pass-the-hash pivot) is evidence on
every account it newly served that day, in its own corroboration channel."""
from umbra_core.assemble import EndpointAssembler, assemble
from umbra_core.detectors import CHANNEL, DETECTOR_ROOT_EVIDENCE, DETECTORS
from umbra_core.records import DayRecord

BASE = "2026-01-05"


def _ev(out, day, user, src, dst):
    out.append({"class_uid": 3002, "day": day, "user": user, "src_host": src, "host": dst,
                "status": "success", "line": len(out) + 1})


def _world():
    ev = []
    users = [f"user{i:02d}" for i in range(40)]
    for d in ("2026-01-05", "2026-01-06"):
        for u in users:                       # a busy server everyone uses
            _ev(ev, d, u, "dc01", "fs01")
        _ev(ev, d, "user00", "ws00", "fs01")
    for u in users:
        _ev(ev, "2026-01-07", u, "dc01", "fs01")
    for u in users[:3]:                       # three new accounts on the busy server
        _ev(ev, "2026-01-07", u.replace("user", "newb"), "dc01", "fs01")
    for u in users[10:20]:                    # one machine, ten accounts it never used
        _ev(ev, "2026-01-07", u, "evil", "srv9")
    return ev


def _by(recs):
    return {(r.user_id, r.day): r for r in recs}


def test_pivot_host_scores_high_busy_server_low():
    r = _by(assemble(_world(), BASE))
    hit = r[("user15", 2)]
    assert (hit.pivot_src_new_accounts, hit.pivot_src_accounts) == (10, 10)
    newb = r[("newb00", 2)]                   # 3 new of 43 on dc01: 9/43, far below 10
    assert newb.pivot_src_new_accounts == 3 and newb.pivot_src_accounts == 43
    assert r[("user30", 2)].pivot_src_new_accounts == 0   # nothing new


def test_known_source_for_the_account_is_not_a_pivot():
    ev = _world()
    _ev(ev, "2026-01-06", "user11", "evil", "srv9")  # user11 used evil before
    r = _by(assemble(ev, BASE))
    assert r[("user11", 2)].pivot_src_new_accounts == 0
    assert r[("user12", 2)].pivot_src_new_accounts == 9   # evil had served user11 already


def test_stream_equals_batch():
    ev = _world()
    a = EndpointAssembler(BASE)
    for d in ("2026-01-05", "2026-01-06", "2026-01-07"):
        a.add_day([e for e in ev if e["day"] == d])
    assert a.records == assemble(ev, BASE)


def test_detector_is_its_own_channel_and_reads_only_pivot_fields():
    assert DETECTORS["pivot_src_fanout"][0] == "GRAPH"
    assert CHANNEL["pivot_src_fanout"] == "pivot"
    assert DETECTOR_ROOT_EVIDENCE["pivot_src_fanout"] == frozenset(
        {"pivot_src_new_accounts", "pivot_src_accounts"})


def test_records_without_auth_graph_never_score():
    rec = DayRecord(user_id="u", day=0, team=0, privileged=False, critical=False, logons=1,
                    failed_logons=0, distinct_accounts=1, distinct_hosts=1, new_host=False,
                    dest_host="", rdp_logons=0, off_hours_logons=0, new_country=False,
                    proc_execs=0, powershell=0, process="", lsass_access=False,
                    cloud_api_calls=0, distinct_apis=0, new_api=False, api_name="",
                    egress_mb=0.0, distinct_egress_dests=0, new_egress_dest=False,
                    egress_dest="", archive_process=False, discovery_queries=0)
    assert rec.pivot_src_new_accounts == 0 and rec.pivot_src_accounts == 0


def test_fleet_novelty_edges_and_rare_destinations():
    from umbra_core.detectors import GRAPH_COUNT_FEATURE
    ev = []
    for d in ("2026-01-05", "2026-01-06"):
        for i in range(5):
            _ev(ev, d, f"user{i}", f"ws{i}", "fs01")
    _ev(ev, "2026-01-07", "user0", "ws0", "fs01")          # known edge
    _ev(ev, "2026-01-07", "user1", "ws9", "fs01")          # new edge for the fleet
    _ev(ev, "2026-01-07", "user2", "ws2", "lonely")        # destination nobody used
    r = _by(assemble(ev, BASE))
    assert r[("user0", 2)].fleet_new_edges == 0
    assert r[("user1", 2)].fleet_new_edges == 1
    assert r[("user2", 2)].fleet_rare_dests == 1 and r[("user2", 2)].fleet_new_edges == 1
    assert r[("user0", 2)].fleet_rare_dests == 0            # fs01 is used by 5 accounts
    assert set(GRAPH_COUNT_FEATURE.values()) <= set(r[("user0", 2)].__dataclass_fields__)
    a = EndpointAssembler(BASE)
    for d in ("2026-01-05", "2026-01-06", "2026-01-07"):
        a.add_day([e for e in ev if e["day"] == d])
    assert a.records == assemble(ev, BASE)

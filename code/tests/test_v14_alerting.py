"""v14 P-ALERTECON (PREREG-v14-ADDENDUM-16): every alert-economy rule on
small hand-built cases. World-level measurement: tools/alert_economy_eval.py."""
from umbra_core import alerting as A
from umbra_core.schemas import CaseV1, EntityRef, FindingV1, VerdictV1

BD = "2026-11-02"


def _v(verdict="suspicious"):
    return VerdictV1(verdict=verdict, confidence="medium", rubric=(), reason_code=None, injection_flag=False,
                     residual_risk=1.0, auto_clear="disabled")


def case(cid, ent, day, tech=("T1003",), risk=30.0, verdict="suspicious", kind="user", engine="endpoint", fids=()):
    return CaseV1(case_id=cid, engine=engine, entity=EntityRef(kind, ent), day=day, date="", risk=risk,
                  families=("RULE", "VOL"), agents=("Credential Access",), channels=("exec",),
                  techniques=tuple(tech), finding_ids=tuple(fids), surfaced_via="corroborated",
                  verdict=_v(verdict))


def by_case(incs):
    return {cid: i for i in incs for cid in i.case_ids}


def test_same_entity_within_window_is_one_incident_across_engines():
    cs = [case("c1", "alice", 30), case("c2", "alice", 33, engine="agnostic"), case("c3", "alice", 45)]
    incs = A.build_incidents(cs, BD)
    m = by_case(incs)
    assert m["c1"] is m["c2"] and m["c3"] is not m["c1"]          # gap 12 > 7: a new incident
    assert m["c1"].engines == ("agnostic", "endpoint")


def test_host_prefix_and_case_normalise_to_one_entity():
    cs = [case("c1", "host:WS-01", 30, kind="host"), case("c2", "ws-01", 31, kind="host", engine="perimeter")]
    assert len({i.incident_id for i in A.build_incidents(cs, BD)}) == 1


def test_campaign_needs_three_entities_and_a_shared_technique():
    cs = [case(f"c{i}", f"u{i}", 30 + (i % 2), tech=("T1110.003",)) for i in range(4)]
    incs = A.build_incidents(cs, BD)
    assert len(incs) == 1 and incs[0].multi_entity and len(incs[0].entities) == 4
    two = A.build_incidents([case("a", "u1", 30, tech=("T1110.003",)), case("b", "u2", 30, tech=("T1110.003",))], BD)
    assert len(two) == 2                                              # 2 entities: not a campaign


def test_global_daily_cap_with_queue_and_expiry():
    cs = [case(f"c{i:02d}", f"user{i:02d}", 30, tech=(f"T{1000 + i}",), risk=float(i)) for i in range(25)]
    incs = A.build_incidents(cs, BD, daily_budget=10, queue_max_wait=1)
    s = A.alert_summary(incs)
    assert s["max_alerts_per_day"] <= 10
    assert s["by_status"] == {"alert": 20, "expired": 5}              # day 30 + day 31 serve 20; 5 expire
    first_day = [i for i in incs if i.status == "alert" and i.alert_day == 30]
    assert min(i.max_risk for i in first_day) > max(i.max_risk for i in incs if i.status == "expired")


def test_severity_outranks_risk_and_explained_uses_no_budget():
    cs = [case("hi", "a", 30, risk=90, verdict="suspicious", tech=("T1",)),
          case("mal", "b", 30, risk=10, verdict="malicious", tech=("T2",)),
          case("ok", "c", 30, risk=99, verdict="benign_explained", tech=("T3",))]
    incs = A.build_incidents(cs, BD, daily_budget=1)
    m = by_case(incs)
    assert m["mal"].status == "alert" and m["ok"].status == "explained" and m["hi"].alert_day == 31


def test_benign_disposition_suppresses_only_subset_techniques_on_that_entity():
    first = A.build_incidents([case("c1", "alice", 30, tech=("T1110.003", "T1078"))], BD)
    rules = A.suppressions_from([A.Disposition(first[0].incident_id, "benign", 31)], first)
    later = [case("same", "alice", 40, tech=("T1078",)),
             case("new_tech", "alice", 41, tech=("T1078", "T1003.001")),
             case("other_user", "bob", 40, tech=("T1078",))]
    m = by_case(A.build_incidents(later, BD, suppressions=rules))
    assert m["same"].status == "suppressed"
    assert m["new_tech"].status == "alert" and m["other_user"].status == "alert"


def test_malicious_disposition_never_suppresses():
    first = A.build_incidents([case("c1", "alice", 30)], BD)
    assert A.suppressions_from([A.Disposition(first[0].incident_id, "malicious", 31)], first) == ()


def test_detector_demotion_needs_volume_and_low_precision():
    def f(fid, det, fam):
        return FindingV1(finding_id=fid, engine="endpoint", detector_id=det, family=fam, channel="x", agent="a",
                         technique="T1", sub_technique="", entity=EntityRef("user", "u"), day=30, date="",
                         pct=0.99, raw=1.0, weight=1.0)
    findings, cases = {}, []
    for i in range(25):
        findings[f"n{i}"], findings[f"r{i}"] = f(f"n{i}", "NOISY", "VOL"), f(f"r{i}", "RULE1", "RULE")
        cases.append(case(f"c{i}", f"u{i}", 30 + i, tech=(f"T{i}",), fids=(f"n{i}", f"r{i}")))
    incs = A.build_incidents(cases, BD, findings=findings, daily_budget=100)
    disp = [A.Disposition(i.incident_id, "benign", 60) for i in incs]
    dem = A.demoted_detectors(disp, incs, cases, findings)
    assert "NOISY" in dem and "RULE1" in dem                         # both 0/25 precise here
    again = A.build_incidents(cases, BD, findings=findings, demoted=frozenset({"NOISY"}), daily_budget=100)
    assert all(i.status == "demoted" for i in again)                 # one family left: not an alert
    few = A.demoted_detectors(disp[:5], incs, cases, findings)
    assert few == frozenset()                                        # < 20 dispositioned cases: no demotion


def test_deterministic_and_order_independent():
    cs = [case(f"c{i}", f"u{i % 5}", 30 + i % 9, tech=(f"T{i % 3}",), risk=float(i)) for i in range(40)]
    a = A.build_incidents(cs, BD)
    b = A.build_incidents(list(reversed(cs)), BD)
    assert a == b


def test_escalation_on_new_technique_or_higher_severity_only():
    """alerting-1.1.0 (ADDENDUM-17): repeats are absorbed, new evidence re-alerts."""
    cs = [case("c1", "alice", 30, tech=("T1078",)),
          case("rep", "alice", 31, tech=("T1078",)),                      # next-day repeat: absorbed
          case("new", "alice", 34, tech=("T1078", "T1003.001")),          # new technique: escalation
          case("sev", "alice", 36, tech=("T1078",), verdict="malicious")]  # higher severity: escalation
    (i,) = A.build_incidents(cs, BD)
    assert i.status == "alert" and i.alert_day == 30 and i.escalation_days == (34, 36)
    assert A.alert_summary((i,))["alert_events"] == 3


def test_escalations_share_the_global_cap():
    first = [case(f"a{k}", f"u{k}", 30, tech=(f"T1{k}",)) for k in range(10)]      # distinct: no campaign
    later = [case(f"b{k}", f"u{k}", 31, tech=(f"T1{k}", f"T9{k}")) for k in range(10)]
    fresh = [case(f"n{k}", f"v{k}", 31, tech=(f"T5{k}",)) for k in range(5)]
    incs = A.build_incidents(first + later + fresh, BD, daily_budget=10)
    per_day = {}
    for i in incs:
        for d in (i.alert_day,) + i.escalation_days:
            per_day[d] = per_day.get(d, 0) + 1
    assert max(per_day.values()) <= 10 and sum(per_day.values()) == 25


def test_expired_item_requeues_on_later_evidence():
    cs = [case(f"c{k}", f"u{k}", 30, tech=(f"T{k}",), risk=50.0) for k in range(3)] + \
         [case("low", "z", 30, tech=("T7",), risk=1.0), case("low2", "z", 36, tech=("T7",), risk=1.0)]
    m = by_case(A.build_incidents(cs, BD, daily_budget=1, queue_max_wait=1))
    assert m["low"] is m["low2"]                                          # one incident (gap 6 <= 7)
    assert m["low"].status == "alert" and m["low"].alert_day == 36    # expired on day 32, re-queued on 36


def test_campaign_needs_identical_pattern_not_one_shared_technique():
    """alerting-1.2.0 (ADDENDUM-18)."""
    cs = [case("a", "u1", 30, tech=("T1", "T2")), case("b", "u2", 30, tech=("T1", "T3")),
          case("c", "u3", 30, tech=("T1", "T4"))]
    assert len(A.build_incidents(cs, BD)) == 3                       # share only T1: separate


def test_new_entity_joining_a_campaign_escalates_once_per_day():
    cs = [case(f"c{k}", f"u{k}", 30, tech=("T1110.003",)) for k in range(3)] +          [case(f"d{k}", f"w{k}", 31, tech=("T1110.003",)) for k in range(5)]
    (i,) = A.build_incidents(cs, BD)
    assert i.multi_entity and i.alert_day == 30 and i.escalation_days == (31,)   # 5 new hosts, 1 update


def test_suppression_never_hides_stronger_or_different_evidence():
    """alerting-1.3.0 (ADDENDUM-19): only what the analyst saw is suppressed."""
    def f(fid, det):
        return FindingV1(finding_id=fid, engine="endpoint", detector_id=det, family="X", channel="x", agent="a",
                         technique="T1078", sub_technique="", entity=EntityRef("user", "alice"), day=30, date="",
                         pct=0.99, raw=1.0, weight=1.0)
    fs = {"f1": f("f1", "D1"), "f2": f("f2", "D2"), "f3": f("f3", "D1")}
    first_cases = [case("c1", "alice", 30, tech=("T1078",), risk=30.0, fids=("f1",))]
    first = A.build_incidents(first_cases, BD, findings=fs)
    rules = A.suppressions_from([A.Disposition(first[0].incident_id, "benign", 31)], first, first_cases, fs)
    later = [case("same", "alice", 40, tech=("T1078",), risk=25.0, fids=("f3",)),
             case("riskier", "alice", 41, tech=("T1078",), risk=60.0, fids=("f3",)),
             case("newdet", "alice", 42, tech=("T1078",), risk=20.0, fids=("f2",)),
             case("worse", "alice", 43, tech=("T1078",), risk=20.0, verdict="malicious", fids=("f3",))]
    m = by_case(A.build_incidents(later, BD, findings=fs, suppressions=rules))
    assert m["same"].status == "suppressed"
    assert all(m[k].status == "alert" for k in ("riskier", "newdet", "worse"))


def test_recurrence_after_quiet_day_escalates():
    """alerting-1.4.0 (ADDENDUM-20)."""
    cs = [case("a", "alice", 30), case("b", "alice", 31), case("c", "alice", 33)]
    (i,) = A.build_incidents(cs, BD)
    assert i.alert_day == 30 and i.escalation_days == (33,)           # 31 absorbed, 33 is a return


def test_malicious_served_over_cap_noise_stays_capped():
    cs = [case(f"n{k}", f"u{k}", 30, tech=(f"T{k}",), risk=90.0) for k in range(10)] + \
         [case(f"m{k}", f"v{k}", 30, tech=(f"T5{k}",), risk=1.0, verdict="malicious") for k in range(3)] + \
         [case(f"s{k}", f"w{k}", 30, tech=(f"T7{k}",), risk=1.0) for k in range(3)]
    incs = A.build_incidents(cs, BD, daily_budget=10, queue_max_wait=0)
    s = A.alert_summary(incs)
    m = by_case(incs)
    assert all(m[f"m{k}"].status == "alert" and m[f"m{k}"].alert_day == 30 for k in range(3))
    assert s["max_non_malicious_per_day"] == 7 and s["by_status"]["expired"] == 6   # malicious rank first inside the cap


def test_novelty_is_per_entity_inside_a_campaign():
    """alerting-1.5.0 (ADDENDUM-22): a host's first credential theft re-alerts
    even when a sibling host in the campaign already showed it."""
    cs = [case(f"b{k}", f"w{k}", 30, tech=("T1071.001",)) for k in range(3)] +          [case("t0", "w0", 31, tech=("T1071.001", "T1552.005")),
          case("t1", "w1", 32, tech=("T1071.001", "T1552.005")),
          case("t2", "w2", 32, tech=("T1071.001", "T1552.005"))]       # same pattern on 3 hosts: one campaign
    (i,) = A.build_incidents(cs, BD)
    assert i.alert_day == 30 and i.escalation_days == (31, 32)


def test_cap_overflow_is_reported_daily_never_silent():
    """Moses's decision (Dec 4 2026): hard cap, overflow in a daily report."""
    cs = [case(f"c{k:02d}", f"user{k:02d}", 30, tech=(f"T{1000 + k}",), risk=float(k)) for k in range(25)]
    incs = A.build_incidents(cs, BD, daily_budget=10, queue_max_wait=1)
    s = A.alert_summary(incs)
    assert s["missed_due_to_cap_by_day"] == {32: 5}
    rep = A.cap_report(incs, 32)
    assert rep["missed_due_to_cap"] == 5 and rep["incidents"][0]["max_risk"] == 4.0
    assert all(i.expired_days == (32,) for i in incs if i.status == "expired")

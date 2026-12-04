"""P-CLOUDAUDIT: Alibaba Cloud ActionTrail (management + data events) end to
end. Synthetic, seeded, built to the documented event structure
(management-event-structure, eventType ApiCall / ConsoleSignin; data events
assumed to share it with eventCategory "Data", stated in HANDOFF-NOTES).

Quiet: 40 RAM users over 60 days (weekday API calls, OSS reads on their
own buckets, console sign-ins from stable office addresses).
Attack, day 45: a console sign-in spray from one new address across many
users, one compromised user creating an AccessKey and attaching a policy,
bulk OSS GetObject reads with that identity, and StopLogging on the trail.
"""
import json
import random
from datetime import datetime, timedelta, timezone

from umbra_core import api, ocsf

BASE = datetime(2026, 10, 5, tzinfo=timezone.utc)      # a Monday, day 0
USERS = [f"ram-dev{i:02d}" for i in range(40)]
ATTACK_IP = "203.0.113.77"


def _ev(t, user, name, svc, ip, etype="ApiCall", cat="Management", rw="Read", err=None, ident="ram-user"):
    e = {"eventId": f"{user}-{t.timestamp()}-{name}", "eventVersion": 1, "sourceIpAddress": ip,
         "userAgent": "aliyun-cli/3.0.200", "eventRW": rw, "eventType": etype,
         "userIdentity": {"type": ident, "principalId": str(int(__import__("hashlib").sha256(user.encode()).hexdigest()[:10], 16)),
                          "accountId": "1234567890123456", "userName": user},
         "serviceName": svc, "requestId": "r", "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
         "isGlobal": svc == "Ram", "acsRegion": "cn-hangzhou", "eventName": name, "eventCategory": cat}
    if err:
        e["errorCode"], e["errorMessage"] = err, "denied"
    return e


def _logs(attack: bool) -> str:
    rng = random.Random(20261204)
    out = []
    for day in range(60):
        if (BASE + timedelta(days=day)).weekday() >= 5:
            continue
        for i, u in enumerate(USERS):
            ip = f"198.51.100.{10 + i % 30}"
            t0 = BASE + timedelta(days=day, hours=rng.randint(8, 10), minutes=rng.randint(0, 59))
            out.append(_ev(t0, u, "ConsoleSignin", "AliyunConsole", ip, etype="ConsoleSignin",
                           err="InvalidPassword" if rng.random() < 0.03 else None))
            for k in range(rng.randint(3, 8)):
                t = t0 + timedelta(minutes=5 + k * 7)
                out.append(_ev(t, u, rng.choice(["DescribeInstances", "DescribeDisks", "DescribeVpcs"]),
                               "Ecs", ip))
            for k in range(rng.randint(5, 40)):
                out.append(_ev(t0 + timedelta(minutes=60 + k), u, "GetObject", "Oss", ip, cat="Data"))
    if attack:
        day = 45
        for k, u in enumerate(USERS):
            t = BASE + timedelta(days=day, hours=2, minutes=k)
            out.append(_ev(t, u, "ConsoleSignin", "AliyunConsole", ATTACK_IP, etype="ConsoleSignin",
                           err="InvalidPassword"))
        v = USERS[7]
        t = BASE + timedelta(days=day, hours=3)
        out.append(_ev(t, v, "ConsoleSignin", "AliyunConsole", ATTACK_IP, etype="ConsoleSignin"))
        out.append(_ev(t + timedelta(minutes=2), v, "CreateAccessKey", "Ram", ATTACK_IP, rw="Write"))
        out.append(_ev(t + timedelta(minutes=3), v, "AttachPolicyToUser", "Ram", ATTACK_IP, rw="Write"))
        for k in range(3000):
            out.append(_ev(t + timedelta(minutes=10, seconds=k), v, "GetObject", "Oss", ATTACK_IP, cat="Data"))
        out.append(_ev(t + timedelta(hours=2), v, "StopLogging", "Actiontrail", ATTACK_IP, rw="Write"))
    out.sort(key=lambda e: (e["eventTime"], e["eventId"]))
    return "\n".join(json.dumps(e) for e in out)


def _run(text):
    norm = ocsf.normalise(text)
    return norm, api.detect_events(norm["events"], BASE.date().isoformat(), {})


def test_actiontrail_is_a_known_format_with_management_and_data_events():
    norm, _ = _run(_logs(attack=False))
    assert norm["formats"] == {"actiontrail": len(norm["events"])} or set(norm["formats"]) == {"actiontrail"}
    cats = {e.get("event_category") for e in norm["events"] if e["class_uid"] == 6003}
    assert cats == {"management", "data"}
    assert not norm["unparsed_lines"]
    signins = [e for e in norm["events"] if e["class_uid"] == 3002]
    assert signins and all(e.get("src_ip") for e in signins)


def test_actiontrail_attack_alerts_and_quiet_weeks_do_not():
    _, quiet = _run(_logs(attack=False))
    _, hot = _run(_logs(attack=True))
    alerts = [i for i in hot.incidents if i.status == "alert"]
    techs = {t for i in alerts for t in i.techniques}
    found = {f.detector_id for f in hot.findings}
    assert {"API_SENSITIVE_RARE", "API_BULK_OBJECT_READ"} <= found, sorted(found)
    assert any(t.startswith(("T1098", "T1685", "T1530", "T1110")) for t in techs), \
        [(i.techniques, i.status, [e.id for e in i.entities]) for i in hot.incidents]
    assert any(e.id == USERS[7] for i in alerts for e in i.entities)
    quiet_alerts = [i for i in quiet.incidents if i.status == "alert"]
    assert len(quiet_alerts) <= 1, [(i.techniques, [e.id for e in i.entities]) for i in quiet_alerts]


def test_k8s_exec_over_websocket_and_token_minting_rules():
    """REAL-K8S-1 findings: modern kube-apiserver logs kubectl exec as GET
    pods/exec; TokenRequest is create serviceaccounts/token."""
    from umbra_core.agnostic import API_SENSITIVE
    def subs(op):
        return {sub for rx, pred, sub, _t in API_SENSITIVE if rx.search(op)}
    assert subs("get pods/exec") == {"T1609"} and subs("create pods/exec") == {"T1609"}
    assert subs("get pods/attach") == {"T1609"}
    assert subs("create serviceaccounts/token") == {"T1528"}
    assert not subs("get pods") and not subs("get pods/log")

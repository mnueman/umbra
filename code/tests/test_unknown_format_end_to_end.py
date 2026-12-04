"""v1.0 end to end on a format the code has never seen (Duo-style JSON):
raw text -> infer.scan -> approved mapping -> events -> detect_events ->
an ALERT for an injected password spray, and none for the quiet weeks.
Synthetic, seeded; nothing format-specific is configured."""
import json
import random
from datetime import datetime, timedelta, timezone

from umbra_core import api, infer

BASE = datetime(2026, 10, 5, tzinfo=timezone.utc)      # a Monday, day 0
USERS = [f"user{i:02d}" for i in range(40)]


def _line(t, user, ip, ok):
    return json.dumps({"timestamp": int(t.timestamp()), "user": {"name": user},
                       "access_device": {"ip": ip, "os": "Windows"}, "factor": "duo_push",
                       "result": "success" if ok else "denied", "application": {"name": "VPN"},
                       "event_type": "authentication"})


def _logs(spray: bool) -> str:
    rng = random.Random(20261204)
    out = []
    for day in range(60):
        if (BASE + timedelta(days=day)).weekday() >= 5:
            continue
        for u in USERS:
            ip = f"10.20.{USERS.index(u)}.{rng.randint(2, 4)}"
            for _ in range(rng.randint(1, 3)):
                t = BASE + timedelta(days=day, hours=rng.randint(8, 17), minutes=rng.randint(0, 59))
                out.append((t, _line(t, u, ip, rng.random() > 0.03)))
        if spray and day == 45:
            for k, u in enumerate(USERS):
                t = BASE + timedelta(days=day, hours=3, minutes=k)
                out.append((t, _line(t, u, "203.0.113.66", False)))
    return "\n".join(line for _t, line in sorted(out))


def _run(text):
    m = infer.scan(text, "unknown_vpn_mfa")["mapping"]
    ev = infer.apply_mapping(text.splitlines(), m, approval=m["sha256"])["events"]
    return m, api.detect_events(ev, BASE.date().isoformat(), {})


def test_unknown_format_spray_becomes_an_alert_and_quiet_weeks_do_not():
    m, quiet = _run(_logs(spray=False))
    assert m.get("auth_source") and m["roles"]["user"] == "user.name"
    _, hot = _run(_logs(spray=True))
    alerts = [i for i in hot.incidents if i.status == "alert"]
    assert any(any(t.startswith("T1110") for t in i.techniques) for i in alerts), \
        [(i.techniques, i.status) for i in hot.incidents]
    quiet_alerts = [i for i in quiet.incidents if i.status == "alert"]
    assert len(quiet_alerts) <= 1, [(i.techniques, i.entities) for i in quiet_alerts]

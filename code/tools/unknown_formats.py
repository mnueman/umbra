"""PREREG-UNKNOWN-FORMATS-1: 16 log formats the code has never seen,
synthetic (seeded), with the ground-truth role of each field.

    python code/tools/unknown_formats.py [dev|judge|all] [out.json]

Field names follow infer's naming: JSON keys dotted, headed columns by
header name, headerless columns colN, key=value by key.
"""
from __future__ import annotations

import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

SEED, N = 20261204, 300
T0 = datetime(2026, 11, 2, 8, 0, tzinfo=timezone.utc)
USERS = ["alice.ng", "bob.oyelaran", "carol.diaz", "dev.patel", "erin.moss", "farid.k", "gwen.li", "hugo.r",
         "svc-backup", "svc-deploy"]
DOM = "example.org"


def _ip(rng, pub=False):
    if pub:
        return f"{rng.choice([34, 52, 104, 151, 185])}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    return f"10.{rng.randint(0, 3)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _times(rng):
    t = T0
    for _ in range(N):
        t += timedelta(seconds=rng.randint(5, 900))
        yield t


def aws_vpc(rng):
    hdr = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"
    out = [hdr]
    for t in _times(rng):
        s = int(t.timestamp())
        out.append(f"2 123456789012 eni-0a1b2c {_ip(rng)} {_ip(rng, True)} {rng.randint(1024, 65535)} "
                   f"{rng.choice([443, 80, 53, 22])} 6 {rng.randint(1, 90)} {rng.randint(60, 90000)} {s} {s + 60} "
                   f"{rng.choice(['ACCEPT', 'ACCEPT', 'REJECT'])} OK")
    return "\n".join(out), {"time": "start", "src_ip": "srcaddr", "dst_ip": "dstaddr", "outcome": "action"}


def azure_signin(rng):
    out = []
    for t in _times(rng):
        u = rng.choice(USERS)
        out.append(json.dumps({"time": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "operationName": "Sign-in activity",
                               "category": "SignInLogs", "resultType": rng.choice(["0", "0", "50126"]),
                               "properties": {"userPrincipalName": f"{u}@{DOM}", "ipAddress": _ip(rng, True),
                                              "appDisplayName": rng.choice(["Office 365", "Azure Portal"]),
                                              "clientAppUsed": "Browser",
                                              "location": {"countryOrRegion": rng.choice(["US", "GB", "NG"])}}}))
    return "\n".join(out), {"time": "time", "user": "properties.userPrincipalName",
                            "src_ip": "properties.ipAddress", "outcome": "resultType"}


def github_audit(rng):
    out = []
    for t in _times(rng):
        out.append(json.dumps({"@timestamp": int(t.timestamp() * 1000),
                               "action": rng.choice(["repo.create", "git.clone", "org.add_member",
                                                     "protected_branch.update", "repo.access"]),
                               "actor": rng.choice(USERS), "actor_ip": _ip(rng, True), "org": "example-org",
                               "repo": f"example-org/{rng.choice(['api', 'web', 'infra'])}",
                               "user_agent": "git/2.45"}))
    return "\n".join(out), {"time": "@timestamp", "user": "actor", "src_ip": "actor_ip", "api_operation": "action"}


def suricata_eve(rng):
    out = []
    for t in _times(rng):
        out.append(json.dumps({"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%f+0000"), "flow_id": rng.randint(1, 10**15),
                               "event_type": "alert", "src_ip": _ip(rng), "src_port": rng.randint(1024, 65535),
                               "dest_ip": _ip(rng, True), "dest_port": rng.choice([443, 80, 445]), "proto": "TCP",
                               "alert": {"action": rng.choice(["allowed", "blocked"]), "signature_id": rng.randint(2000000, 2999999),
                                         "signature": "ET POLICY example", "severity": rng.randint(1, 3)}}))
    return "\n".join(out), {"time": "timestamp", "src_ip": "src_ip", "dst_ip": "dest_ip", "outcome": "alert.action"}


def iis_w3c(rng):
    out = ["#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0",
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status time-taken"]
    for t in _times(rng):
        out.append(f"{t:%Y-%m-%d} {t:%H:%M:%S} 10.9.0.5 {rng.choice(['GET', 'POST'])} /{rng.choice(['owa', 'api/v1/items', 'login'])} - 443 "
                   f"{rng.choice(USERS + ['-'])} {_ip(rng, True)} Mozilla/5.0 {rng.choice([200, 200, 302, 401, 500])} {rng.randint(3, 900)}")
    return "\n".join(out), {"time": "time", "user": "cs-username", "src_ip": "c-ip", "outcome": "sc-status"}


def nginx_json(rng):
    out = []
    for t in _times(rng):
        out.append(json.dumps({"time_iso8601": t.strftime("%Y-%m-%dT%H:%M:%S+00:00"), "remote_addr": _ip(rng, True),
                               "remote_user": rng.choice(USERS + ["-"]), "request_method": rng.choice(["GET", "POST"]),
                               "request_uri": rng.choice(["/", "/api/login", "/static/app.js"]),
                               "status": rng.choice([200, 200, 304, 401, 404, 500]), "body_bytes_sent": rng.randint(0, 90000),
                               "http_user_agent": "curl/8.4"}))
    return "\n".join(out), {"time": "time_iso8601", "user": "remote_user", "src_ip": "remote_addr", "outcome": "status"}


def logfmt_app(rng):
    out = []
    for t in _times(rng):
        out.append(f'ts={t:%Y-%m-%dT%H:%M:%SZ} level={rng.choice(["info", "warn"])} svc=billing '
                   f'event={rng.choice(["invoice.create", "invoice.pay", "session.start"])} account={rng.choice(USERS)} '
                   f'client_ip={_ip(rng, True)} result={rng.choice(["ok", "ok", "denied"])} dur_ms={rng.randint(1, 500)}')
    return "\n".join(out), {"time": "ts", "user": "account", "src_ip": "client_ip", "api_operation": "event",
                            "outcome": "result"}


def pipe_custom(rng):
    out = ["when|who|from_ip|what|status"]
    for t in _times(rng):
        out.append(f"{t:%d/%m/%Y %H:%M:%S}|{rng.choice(USERS)}|{_ip(rng)}|{rng.choice(['export', 'view', 'delete'])}|"
                   f"{rng.choice(['success', 'success', 'failure'])}")
    return "\n".join(out), {"time": "when", "user": "who", "src_ip": "from_ip", "api_operation": "what",
                            "outcome": "status"}


# ---- judge formats (the last 8)

def paloalto_csv(rng):
    out = []
    for t in _times(rng):
        out.append(f"1,{t:%Y/%m/%d %H:%M:%S},0123456789,TRAFFIC,end,2560,{t:%Y/%m/%d %H:%M:%S},{_ip(rng)},"
                   f"{_ip(rng, True)},0.0.0.0,0.0.0.0,allow-web,example\\{rng.choice(USERS)},,ssl,vsys1,trust,untrust,"
                   f"ethernet1/1,ethernet1/2,fwd,{rng.choice(['allow', 'allow', 'deny'])}")
    return "\n".join(out), {"time": "col1", "src_ip": "col7", "dst_ip": "col8", "user": "col12", "outcome": "col21"}


def fortinet_kv(rng):
    out = []
    for t in _times(rng):
        out.append(f'<189>date={t:%Y-%m-%d} time={t:%H:%M:%S} devname="FGT60F" type="traffic" subtype="forward" '
                   f'srcip={_ip(rng)} dstip={_ip(rng, True)} dstport={rng.choice([443, 53])} action="{rng.choice(["accept", "deny"])}" '
                   f'user="{rng.choice(USERS)}" sentbyte={rng.randint(60, 90000)}')
    return "\n".join(out), {"time": "time", "src_ip": "srcip", "dst_ip": "dstip", "user": "user", "outcome": "action"}


def duo_auth(rng):
    out = []
    for t in _times(rng):
        out.append(json.dumps({"timestamp": int(t.timestamp()), "user": {"name": rng.choice(USERS)},
                               "access_device": {"ip": _ip(rng, True), "os": "Windows"},
                               "factor": rng.choice(["duo_push", "phone_call"]),
                               "result": rng.choice(["success", "success", "denied"]),
                               "application": {"name": "VPN"}, "event_type": "authentication"}))
    return "\n".join(out), {"time": "timestamp", "user": "user.name", "src_ip": "access_device.ip", "outcome": "result"}


def postgres_auth(rng):
    out = []
    for t in _times(rng):
        u = rng.choice(USERS)
        out.append(f"{t:%Y-%m-%d %H:%M:%S}.123 UTC [{rng.randint(1000, 9999)}] {u}@appdb FATAL:  password authentication "
                   f"failed for user \"{u}\" connection from {_ip(rng)}" if rng.random() < 0.3 else
                   f"{t:%Y-%m-%d %H:%M:%S}.123 UTC [{rng.randint(1000, 9999)}] {u}@appdb LOG:  connection authorized: "
                   f"user={u} database=appdb host={_ip(rng)}")
    return "\n".join(out), {"time": None, "user": None, "src_ip": None}     # free text: PRIMARY = any time + entity


def m365_audit(rng):
    out = []
    for t in _times(rng):
        out.append(json.dumps({"CreationTime": t.strftime("%Y-%m-%dT%H:%M:%S"), "Id": f"{rng.getrandbits(64):x}",
                               "Operation": rng.choice(["FileDownloaded", "MailItemsAccessed", "New-InboxRule", "UserLoggedIn"]),
                               "OrganizationId": "0000", "RecordType": rng.choice([6, 50, 15]),
                               "ResultStatus": rng.choice(["Succeeded", "Failed"]), "UserId": f"{rng.choice(USERS)}@{DOM}",
                               "ClientIP": _ip(rng, True), "Workload": rng.choice(["SharePoint", "Exchange"])}))
    return "\n".join(out), {"time": "CreationTime", "user": "UserId", "src_ip": "ClientIP", "api_operation": "Operation",
                            "outcome": "ResultStatus"}


def cloudflare_http(rng):
    out = []
    for t in _times(rng):
        out.append(json.dumps({"EdgeStartTimestamp": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "ClientIP": _ip(rng, True),
                               "ClientRequestHost": "www.example.org", "ClientRequestMethod": rng.choice(["GET", "POST"]),
                               "ClientRequestURI": rng.choice(["/", "/login", "/wp-admin"]),
                               "EdgeResponseStatus": rng.choice([200, 200, 403, 404]), "SecurityAction": rng.choice(["allow", "block"]),
                               "ClientCountry": rng.choice(["us", "de", "br"]), "RayID": f"{rng.getrandbits(48):x}"}))
    return "\n".join(out), {"time": "EdgeStartTimestamp", "src_ip": "ClientIP", "outcome": "EdgeResponseStatus"}


def k8s_nested(rng):
    out = []
    for t in _times(rng):
        out.append(json.dumps({"event": {"requestReceivedTimestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                                         "verb": rng.choice(["get", "list", "create", "delete"]),
                                         "user": {"username": rng.choice(USERS), "groups": ["dev"]},
                                         "sourceIPs": [_ip(rng)], "objectRef": {"resource": rng.choice(["pods", "secrets"]),
                                                                                "namespace": "default"},
                                         "responseStatus": {"code": rng.choice([200, 201, 403])}},
                               "cluster": "c1"}))
    return "\n".join(out), {"time": "event.requestReceivedTimestamp", "user": "event.user.username",
                            "api_operation": "event.verb", "outcome": "event.responseStatus.code"}


def dhcp_csv(rng):
    out = ["ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name"]
    for t in _times(rng):
        out.append(f"{rng.choice([10, 11, 12])},{t:%m/%d/%y},{t:%H:%M:%S},{rng.choice(['Assign', 'Renew', 'Release'])},"
                   f"{_ip(rng)},WKS-{rng.randint(100, 999)}.corp,00155D{rng.getrandbits(24):06X},")
    return "\n".join(out), {"time": "Time", "src_ip": "IP Address"}


FORMATS = [aws_vpc, azure_signin, github_audit, suricata_eve, iis_w3c, nginx_json, logfmt_app, pipe_custom,
           paloalto_csv, fortinet_kv, duo_auth, postgres_auth, m365_audit, cloudflare_http, k8s_nested, dhcp_csv]
DEV, JUDGE = FORMATS[:8], FORMATS[8:]
SCORED = ("time", "user", "src_ip", "dst_ip", "api_operation")   # PREREG-UNKNOWN-FORMATS-1


def evaluate(fmts) -> list:
    from umbra_core import infer
    rows = []
    for f in fmts:
        text, truth = f(random.Random(f"{SEED}:{f.__name__}"))
        s1 = infer.scan(text, f.__name__)
        m = s1["mapping"]
        same = m["sha256"] == infer.scan(text, f.__name__)["mapping"]["sha256"]
        roles = dict(m["roles"])
        # A time split into date + clock columns (W3C, FortiGate) is the
        # same information: the clock column stands for "time".
        if "time" not in roles and "time_clock" in roles and "time_date" in roles:
            roles["time"] = roles["time_clock"]
        # PREREG roles only: time, user, src_ip, dst_ip, action / operation
        truth = {k: v for k, v in truth.items() if k in SCORED}
        if all(v is None for v in truth.values()):            # free text: some time + some entity
            primary = "time" in roles and ("user" in roles or "src_ip" in roles)
            all_ok = primary
            wrong = []
        else:
            ent = "user" if truth.get("user") else "src_ip"
            primary = roles.get("time") == truth["time"] and roles.get(ent) == truth[ent]
            wrong = sorted(r for r in set(truth) | set(roles)
                           if r in truth and roles.get(r) != truth[r]
                           or r not in truth and r in SCORED)
            all_ok = not wrong
        rows.append({"format": f.__name__, "container": m["container"]["container"], "primary": primary,
                     "all_roles": all_ok, "wrong_roles": wrong, "proposed": roles, "truth": truth,
                     "needs_review": list(m["needs_review"]), "deterministic": same})
    return rows


def main(argv):
    which = argv[0] if argv else "dev"
    fmts = {"dev": DEV, "judge": JUDGE, "all": FORMATS}[which]
    rows = evaluate(fmts)
    summ = {"set": which, "primary": sum(r["primary"] for r in rows), "all_roles": sum(r["all_roles"] for r in rows),
            "n": len(rows), "deterministic": all(r["deterministic"] for r in rows)}
    res = {"summary": summ, "rows": rows}
    if len(argv) > 1:
        Path(argv[1]).write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    for r in rows:
        print(f'{r["format"]:16} {r["container"]:9} primary={r["primary"]!s:5} all={r["all_roles"]!s:5} wrong={r["wrong_roles"]}')
    print(json.dumps(summ))


if __name__ == "__main__":
    main(sys.argv[1:])

"""v10 (Claude, Day 4 3 PM continuation): log-source-agnostic onboarding,
step 2 (Moses, Dec 2 4:06 PM, TOP PRIORITY: "add a source, Umbra scans
it, says which TTPs and attacks it can detect, turns on only those agent
modules").

source_map.py (step 1) is the contract: which OCSF classes and attributes
each detector needs. This module is the first working path from RAW
LINES to that contract:

  raw lines --detect_format--> parser --> OCSF event dicts
            --profile()--> classes seen, attributes present, coverage
            --onboard()--> capability() per detector, agent modules ON/OFF,
                           TTPs the source can and cannot support
            --rule_pass()--> the stateless RULE detectors run on the
                           normalised events (same regexes as the scored
                           pipeline, no copies)
            --aggregate()--> per (user, day) DayRecord field counts

Six parsers, all real public log formats (the sample lines in
umbra_core/samples are synthetic, written in those exact formats):
  k8s_audit   Kubernetes audit.k8s.io/v1 Event JSON (API server audit log)
  cloudtrail  AWS CloudTrail record JSON (single record or {"Records": []})
  auditd      Linux auditd raw records (SYSCALL / EXECVE / USER_LOGIN),
              EXECVE arguments hex-decoded, records joined by serial
  cisco_ios   Cisco IOS syslog (%SEC_LOGIN-*, %SYS-5-CONFIG_I,
              %SEC-6-IPACCESSLOGP)
  web_access  NCSA Combined Log Format (web servers, crawlers hit these)
  zeek_conn   Zeek conn.log, JSON writer
  zeek_dns    Zeek dns.log, JSON writer

OCSF class ids: 1007 Process Activity, 3002 Authentication, 4001 Network
Activity, 4002 HTTP Activity, 5019 Device Config State Change, 6003 API
Activity. A class no detector consumes yet (5019 today) is reported as
"collected, no detector", never dropped.

Determinism: no clock, no randomness; every output sorted. A line that
matches no parser is counted as unparsed and reported, never guessed.
What this is not: a streaming ingest service. It is the reference
implementation the adapters must match, and the test of what a source
can detect before any data flows.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from types import SimpleNamespace

# ---------------------------------------------------------------- helpers


def _day(ts: str) -> str:
    """ISO-8601 or epoch seconds -> YYYY-MM-DD in UTC."""
    if re.fullmatch(r"\d+(\.\d+)?", ts):
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d")
    return ts[:10]


def _ev(cls: int, fmt: str, line_no: int, user: str, day: str, **kw) -> dict:
    # v10 late: Windows writes "-" for "no user" (seen across the OTRF
    # captures); it is not an entity.
    e = {"class_uid": cls, "source_format": fmt, "line": line_no,
         "user": "" if (user or "").strip() == "-" else (user or ""), "day": day}
    e.update(kw)
    return e

# ---------------------------------------------------------------- parsers


def parse_k8s_audit(line: str, n: int) -> list:
    d = json.loads(line)
    if d.get("kind") != "Event" or not str(d.get("apiVersion", "")).startswith("audit.k8s.io"):
        return []
    user = (d.get("user") or {}).get("username", "")
    ref = d.get("objectRef") or {}
    op = f"{d.get('verb', '')} {ref.get('resource', '')}"
    if ref.get("subresource"):
        op += "/" + ref["subresource"]
    code = int((d.get("responseStatus") or {}).get("code", 200))
    day = _day(d.get("requestReceivedTimestamp") or d.get("stageTimestamp", ""))
    out = [_ev(6003, "k8s_audit", n, user, day, api_operation=op.strip(),
               status="failure" if code >= 400 else "success",
               src_ip=(d.get("sourceIPs") or [""])[0])]
    if code in (401, 403):
        out.append(_ev(3002, "k8s_audit", n, user, day, status="failure"))
    if ref.get("subresource") == "exec":
        cmd = re.findall(r"[?&]command=([^&]*)", d.get("requestURI", ""))
        if cmd:
            from urllib.parse import unquote_plus
            argv = [unquote_plus(c) for c in cmd]
            out.append(_ev(1007, "k8s_audit", n, user, day, process=argv[0],
                           cmd_line=" ".join(argv)))
    return out


def parse_cloudtrail(line: str, n: int) -> list:
    d = json.loads(line)
    recs = d["Records"] if isinstance(d, dict) and "Records" in d else [d]
    out = []
    for r in recs:
        if "eventName" not in r or "eventSource" not in r:
            continue
        ui = r.get("userIdentity") or {}
        user = ui.get("userName") or ui.get("arn", "")
        day = _day(r.get("eventTime", ""))
        svc = r["eventSource"].split(".")[0]
        if r["eventName"] == "ConsoleLogin":
            ok = (r.get("responseElements") or {}).get("ConsoleLogin") == "Success"
            out.append(_ev(3002, "cloudtrail", n, user, day,
                           status="success" if ok else "failure"))
            continue
        out.append(_ev(6003, "cloudtrail", n, user, day,
                       api_operation=f"{svc}:{r['eventName']}",
                       status="failure" if r.get("errorCode") else "success",
                       request=r.get("requestParameters") or {},
                       **_cloud_src(r.get("sourceIPAddress"), r.get("userAgent"))))
    return out


_IP_LIKE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*)$")


def _cloud_src(ip, agent) -> dict:
    """Caller address and agent of a cloud audit record. A service name
    (ecs.aliyuncs.com, AWS Internal) or "Internal" is not an address."""
    out = {}
    if isinstance(ip, str) and _IP_LIKE.match(ip.strip()):
        out["src_ip"] = ip.strip()
    if isinstance(agent, str) and agent:
        out["user_agent"] = agent[:500]
    return out


def _actiontrail_user(ui: dict) -> str:
    """ActionTrail userIdentity -> one stable account name: userName (RAM
    user, root, RoleName:Session), else principalId, else the AccessKey,
    else the identity type (system, saml-user ...)."""
    for k in ("userName", "principalId", "accessKeyId"):
        if ui.get(k):
            return str(ui[k])
    return str(ui.get("type", ""))


def parse_actiontrail(line: str, n: int) -> list:
    """Alibaba Cloud ActionTrail (management and data events). Console
    sign-ins become authentication (3002); every other event is an API
    operation (6003) named Service:EventName, with the event category
    (management / data) and read / write kept."""
    d = json.loads(line)
    recs = d if isinstance(d, list) else [d]
    out = []
    for r in recs:
        if not isinstance(r, dict) or "eventName" not in r:
            continue
        ui = r.get("userIdentity") or {}
        user = _actiontrail_user(ui)
        day = _day(r.get("eventTime", ""))
        src = _cloud_src(r.get("sourceIpAddress"), r.get("userAgent"))
        failed = bool(r.get("errorCode") or r.get("errorMessage"))
        if r.get("eventType") == "ConsoleSignin":
            out.append(_ev(3002, "actiontrail", n, user, day, status="failure" if failed else "success",
                           auth_type="console", **src))
            continue
        svc = str(r.get("serviceName") or r.get("eventSource") or "").split(".")[0]
        out.append(_ev(6003, "actiontrail", n, user, day, api_operation=f"{svc}:{r['eventName']}",
                       status="failure" if failed else "success",
                       request=r.get("requestParameters") or {},
                       event_category=str(r.get("eventCategory") or "Management").lower(),
                       access=str(r.get("eventRW") or "").lower(),
                       identity_type=str(ui.get("type", "")), **src))
    return out


# v10: auditd with name_format set prefixes "node=<host> " (common when
# several hosts forward to one collector); the node keeps their serials
# apart.
_AUDIT = re.compile(r"^(?:node=\S+ )?type=(\w+) msg=audit\((\d+\.\d+|\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?):(\d+)\)\s*:\s*(.*)$")
_AUDIT_NODE = re.compile(r"^node=(\S+) ")


def audit_node(line: str) -> str:
    m = _AUDIT_NODE.match(line.strip())
    return m.group(1) if m else ""
_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')


def _audit_val(v: str) -> str:
    if v.startswith('"'):
        return v[1:-1]
    if re.fullmatch(r"[0-9A-Fa-f]+", v) and len(v) % 2 == 0 and len(v) >= 2:
        try:
            return bytes.fromhex(v).decode("utf-8", "replace").replace("\x00", " ")
        except ValueError:
            return v
    return v


def parse_auditd_lines(lines: list) -> tuple:
    """auditd splits one event over several records sharing a serial; join
    them first. Returns (events, parsed_line_numbers)."""
    groups, used = defaultdict(dict), set()
    views = []
    for n, line in lines:
        m = _AUDIT.match(line.strip())
        if not m:
            continue
        used.add(n)
        typ, ts, serial, rest = m.groups()
        # only fields auditd may hex-encode are decoded (a numeric argc=73
        # is not the text "s": found on real logs, REAL-LINUX-1)
        kv = {k: (_audit_val(v) if (k in _AUDIT_HEX_KEYS or re.fullmatch(r"a\d+(\[\d+\])?", k))
                  else (v[1:-1] if v.startswith('"') and v.endswith('"') else v))
              for k, v, _ in _KV.findall(rest)}
        if typ == "PROCTITLE":
            # raw form: a quoted string or hex (NUL-separated argv);
            # interpreted form (ausearch -i / ENRICHED): the command runs to
            # the end of the record, spaces included
            pm = re.search(r"\bproctitle=(.*)$", rest)
            val = pm.group(1).strip() if pm else ""
            if val and not val.startswith('"') and not re.fullmatch(r"[0-9A-Fa-f]+", val):
                kv["proctitle"] = val
        g = groups[(audit_node(line), ts, serial)]
        g.setdefault("line", n)
        g[typ] = kv
        g["ts"] = ts
        views.append((n, ts, typ, kv, (audit_node(line), ts, serial)))
    users = {}
    out = []
    group_user = {}
    for (_node, _ts, _s), g in sorted(groups.items()):
        sc = g.get("SYSCALL", {})
        auid = sc.get("auid") or g.get("USER_LOGIN", {}).get("auid", "")
        named = auid if auid and not re.fullmatch(r"\d+|unset|4294967295", auid) else ""
        user = sc.get("AUID") or users.get(auid) or named or (f"uid:{auid}" if auid else "")
        day = _audit_day(g["ts"])
        group_user[(_node, _ts, _s)] = user
        exe = {"process_path": sc["exe"]} if sc.get("exe") else {}
        is_exec = sc.get("syscall") in ("execve", "59", "execveat", "322") if sc else True
        if "EXECVE" in g:
            ex = g["EXECVE"]
            argc = int(ex["argc"]) if str(ex.get("argc", "")).isdigit() else 0
            argv = [ex.get(f"a{i}", "") for i in range(min(argc, 4096))] or \
                [ex[k] for k in sorted((k for k in ex if re.fullmatch(r"a\d+", k)), key=lambda k: int(k[1:]))]
            out.append(_ev(1007, "auditd", g["line"], user, day,
                           process=(argv[0] if argv else sc.get("comm", "")),
                           cmd_line=" ".join(argv), **exe))
        elif "PROCTITLE" in g and g["PROCTITLE"].get("proctitle"):
            # REAL-LINUX-1: many hosts log PROCTITLE (+ SYSCALL) without an
            # EXECVE record; the proctitle is the process's command line
            cmd = " ".join(g["PROCTITLE"]["proctitle"].split())
            out.append(_ev(1007, "auditd", g["line"], user, day, process=cmd.split(" ")[0],
                           cmd_line=cmd, **({} if is_exec else {"activity": f"syscall:{sc.get('syscall', '')}"}),
                           **exe))
        elif sc and is_exec and (sc.get("exe") or sc.get("comm")):
            out.append(_ev(1007, "auditd", g["line"], user, day,
                           process=(sc.get("exe") or sc.get("comm", "")).rsplit("/", 1)[-1],
                           cmd_line=sc.get("comm", ""), **exe))
        if "USER_LOGIN" in g:
            ul = g["USER_LOGIN"]
            out.append(_ev(3002, "auditd", g["line"], ul.get("acct", user), day,
                           status="success" if ul.get("res") == "success" else "failure"))
    # P-SIGMA (Linux): every audit record as a rule view, in its own field
    # names (type, a0, name, exe, key ...), for Sigma auditd rules. The
    # endpoint assembler drops this class.
    for n, ts, typ, kv, gk in views:
        um = {k: str(v)[:MAX_VIEW_VALUE] for k, v in kv.items()}
        um["type"] = typ
        out.append(_ev(RULE_VIEW_CLASS, "auditd", n, group_user.get(gk, ""), _audit_day(ts),
                       view_category="auditd", unmapped=um))
    return out, used


_AUDIT_HEX_KEYS = frozenset({"proctitle", "name", "comm", "exe", "cmd", "data", "acct", "cwd",
                             "path", "old-name", "new-name"})
RULE_VIEW_CLASS = 99      # not an OCSF class: a rule-engine view of one raw record
MAX_VIEW_VALUE = 20_000


def _audit_day(ts: str) -> str:
    """auditd timestamp: epoch seconds, or the interpreted MM/DD/YYYY HH:MM:SS.mmm."""
    m = re.fullmatch(r"(\d{2})/(\d{2})/(\d{4}) .*", ts)
    if m:
        return f"{m.group(3)}-{m.group(1)}-{m.group(2)}"
    return _day(ts)


_MON = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_IOS = re.compile(r"(\w{3})\s+(\d+)\s[\d:.]+:\s+%([A-Z_]+-\d-[A-Z_]+):\s*(.*)$")


def parse_cisco_ios(line: str, n: int, year: int) -> list:
    m = _IOS.search(line)
    if not m:
        return []
    mon, dd, mnem, msg = m.groups()
    day = f"{year:04d}-{_MON[mon]:02d}-{int(dd):02d}"
    u = re.search(r"\[user: ([^\]]+)\]", msg)
    user = u.group(1) if u else ""
    if mnem.startswith("SEC_LOGIN-") and "LOGIN_" in mnem:
        return [_ev(3002, "cisco_ios", n, user, day,
                    status="success" if "SUCCESS" in mnem else "failure")]
    if mnem == "SYS-5-CONFIG_I":
        by = re.search(r"by (\S+)", msg)
        return [_ev(5019, "cisco_ios", n, by.group(1) if by else "", day)]
    if mnem.startswith("SEC-6-IPACCESSLOG"):
        f = re.search(r"(permitted|denied) (\w+) ([\d.]+)\(\d+\) -> ([\d.]+)\(\d+\)", msg)
        if f:
            return [_ev(4001, "cisco_ios", n, "", day, action=f.group(1),
                        src_ip=f.group(3), dst_ip=f.group(4), bytes_out=0)]
    return []


_CLF = re.compile(r'^(\S+) \S+ (\S+) \[(\d{2})/(\w{3})/(\d{4}):[^\]]+\] '
                  r'"(\S+) (\S+)[^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$')


def parse_web_access(line: str, n: int) -> list:
    m = _CLF.match(line.strip())
    if not m:
        return []
    ip, user, dd, mon, yyyy, meth, path, code, size, _ref, ua = m.groups()
    return [_ev(4002, "web_access", n, "" if user == "-" else user,
                f"{yyyy}-{_MON[mon]:02d}-{dd}", src_ip=ip, http_method=meth,
                url_path=path, status_code=int(code), direction="inbound",
                bytes_out=0 if size == "-" else int(size), user_agent=ua)]


def parse_zeek_dns(line: str, n: int) -> list:
    d = json.loads(line)
    if "query" not in d or "id.orig_h" not in d:
        return []
    return [_ev(4003, "zeek_dns", n, "", _day(str(d.get("ts", "0"))),
                src_ip=d["id.orig_h"], query=d["query"],
                qtype=d.get("qtype_name", ""), rcode=d.get("rcode_name", ""))]


def parse_zeek_conn(line: str, n: int) -> list:
    d = json.loads(line)
    if "id.orig_h" not in d or "id.resp_h" not in d:
        return []
    return [_ev(4001, "zeek_conn", n, "", _day(str(d.get("ts", "0"))),
                src_ip=d["id.orig_h"], dst_ip=d["id.resp_h"],
                bytes_out=int(d.get("orig_bytes") or 0))]


# REAL-4: XML allows either quote; Splunk and many shippers write xmlns='...'
_WIN_NS = re.compile(r"""\sxmlns=(["'])[^"']+\1""")


def parse_win_event_xml(line: str, n: int) -> list:
    """Windows event rendered as XML, one <Event> per line (wevtutil qe
    /f:xml, Get-WinEvent ToXml(), WEF). Security 4624/4625/4663/4688/4698/1102
    and Sysmon 1 (process create) / 3 (network) / 10 (process access) /
    11 (file create)."""
    import xml.etree.ElementTree as ET
    root = ET.fromstring(_WIN_NS.sub("", line.strip(), count=1))
    sysn = root.find("System")
    prov = sysn.find("Provider").get("Name", "")
    eid = int(sysn.findtext("EventID", "0"))
    day = sysn.find("TimeCreated").get("SystemTime", "")[:10]
    data = {d.get("Name"): (d.text or "") for d in root.iter("Data")}
    return _win_event(prov, eid, day, data, n, "win_event_xml")


def parse_win_json(line: str, n: int) -> list:
    """v10: Windows events as flat JSON, one event per line, EventData
    fields at top level (NXLog im_msvistalog / Winlogbeat-to-Logstash
    flattening, the layout of the public OTRF Security-Datasets). Same
    event mapping as the XML parser."""
    d = json.loads(line)
    prov = str(d.get("SourceName") or d.get("Channel") or "")
    # UTC fields first. TimeCreated / EventTime may be collector-local:
    # in the OTRF dumpert capture TimeCreated (4688) runs 16 h behind
    # Sysmon UtcTime for the same process start.
    ts = str(d.get("UtcTime") or d.get("@timestamp") or d.get("EventTime")
             or d.get("TimeCreated") or "")
    data = {k: ("" if v is None else str(v)) for k, v in d.items()}
    return _win_event(prov, int(d.get("EventID", 0)), ts[:10], data, n, "win_json")


def _win_event(prov: str, eid: int, day: str, data: dict, n: int, fmt: str) -> list:
    sysmon = "Sysmon" in prov
    if not sysmon and eid in (4624, 4625):
        return [_ev(3002, fmt, n, data.get("TargetUserName", ""), day,
                    status="success" if eid == 4624 else "failure",
                    logon_type=data.get("LogonType", ""))]
    if not sysmon and eid == 4688:
        img = data.get("NewProcessName", "")
        e = {"process": img.split("\\")[-1]}
        if data.get("CommandLine"):
            e["cmd_line"] = data["CommandLine"]
        return [_ev(1007, fmt, n, data.get("SubjectUserName", ""), day, **e)]
    if not sysmon and eid == 4663:
        # object access; AccessMask 0x1 = ReadData on a file
        if data.get("ObjectType", "File") == "File":
            act = "read" if data.get("AccessMask", "").lower() in ("0x1", "0x20") else "update"
            return [_ev(1001, fmt, n, data.get("SubjectUserName", ""), day,
                        activity=act, file_name=data.get("ObjectName", ""))]
        return []
    if not sysmon and eid == 4698:
        return [_ev(1006, fmt, n, data.get("SubjectUserName", ""), day,
                    activity="create", job_name=data.get("TaskName", ""))]
    if not sysmon and eid in (4103, 4104):
        # v10: PowerShell module (4103) and script block (4104) logging.
        # Carried as Process Activity with activity "script": the rules
        # read the text, the aggregate does not count it as an execution
        # (one process logs many). 4103's "Host Application" is the full
        # launching command line (measured on the OTRF Empire capture:
        # powershell.exe -noP -sta -w 1 -enc ...).
        if eid == 4104:
            texts = [data.get("ScriptBlockText", "")]
        else:
            h = re.search(r"Host Application\s*=\s*([^\r\n]+)", data.get("ContextInfo", ""))
            # REAL-3 P2: the 4103 Payload (CommandInvocation / ParameterBinding)
            # carries module activity such as sekurlsa:: or Get-NetSession
            texts = [h.group(1).strip() if h else "", data.get("Payload", "")]
        user = (data.get("AccountName") or data.get("UserID") or "").split("\\")[-1]
        return [_ev(1007, fmt, n, user, day, activity="script", process="powershell.exe",
                    cmd_line=t[:8192]) for t in texts if t and t.strip()]
    if not sysmon and eid == 800 and "PowerShell" in (data.get("SourceName", "") + prov):
        # REAL-3 P2: classic PowerShell pipeline execution details (800)
        text = data.get("Message", "") or data.get("ContextInfo", "")
        if not text.strip():
            return []
        user = (data.get("UserId") or data.get("AccountName") or "").split("\\")[-1]
        return [_ev(1007, fmt, n, user, day, activity="script", process="powershell.exe",
                    cmd_line=text[:8192])]
    if not sysmon and eid in (7045, 4697):
        # REAL-3 P1: service installs (System 7045, Security 4697): a
        # "service_install" view whose text is the service image path
        image = data.get("ImagePath") or data.get("ServiceFileName") or ""
        if not image.strip():
            return []
        user = (data.get("AccountName") or data.get("SubjectUserName") or "").split("\\")[-1]
        exe = image.strip().strip('"').split()[0].replace("/", "\\").split("\\")[-1] if image.strip() else ""
        return [_ev(1007, fmt, n, user, day, activity="service_install", process=exe,
                    cmd_line=image[:8192], job_name=data.get("ServiceName", ""),
                    host=(data.get("Hostname") or data.get("Computer") or "").split(".")[0].lower())]
    if not sysmon and eid == 5156:
        # WFP permitted connection; %%14593 = outbound. No user field.
        if data.get("Direction", "") not in ("%%14593", "Outbound"):
            return []
        return [_ev(4001, fmt, n, "", day, src_ip=data.get("SourceAddress", ""),
                    dst_ip=data.get("DestAddress", ""), bytes_out=0,
                    process=data.get("Application", "").split("\\")[-1],
                    host=(data.get("Hostname") or data.get("Computer") or "").split(".")[0].lower())]
    if not sysmon and eid == 4662:
        # v10 late: directory replication request (DCSync, T1003.006).
        # Elastic "Potential Credential Access via DCSync": AccessMask
        # 0x100 and a replication right (name or GUID), excluding
        # machine accounts (*$), MSOL_* and SID S-1-0-0.
        props = data.get("Properties", "").lower()
        rep = any(g in props for g in ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                                        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
                                        "89e95b76-444d-4c62-991a-0facbeda640c",
                                        "ds-replication-get-changes"))
        u = data.get("SubjectUserName", "")
        if not rep or data.get("AccessMask", "").lower() != "0x100" or u.endswith("$") \
                or u.upper().startswith("MSOL_") or data.get("SubjectUserSid", "") == "S-1-0-0":
            return []
        return [_ev(6003, fmt, n, u, day, api_operation="drsuapi:DsGetNCChanges",
                    status="success")]
    if not sysmon and eid == 1102:
        return [_ev(1008, fmt, n, data.get("SubjectUserName", ""), day,
                    activity="clear")]
    user = data.get("User", "").split("\\")[-1]
    if sysmon and eid == 1:
        return [_ev(1007, fmt, n, user, day,
                    process=data.get("Image", "").split("\\")[-1],
                    cmd_line=data.get("CommandLine", ""),
                    proc_guid=data.get("ProcessGuid", "").lower())]
    if sysmon and eid == 10:
        tgt = data.get("TargetImage", "").split("\\")[-1].lower()
        return [_ev(1007, fmt, n, data.get("SourceUser", user).split("\\")[-1], day,
                    activity="open", target_process=tgt,
                    granted_access=data.get("GrantedAccess", ""),
                    src_guid=data.get("SourceProcessGUID", "").lower(),
                    host=(data.get("Hostname") or data.get("Computer") or "").split(".")[0].lower(),
                    process=data.get("SourceImage", "").split("\\")[-1])]
    if sysmon and eid == 13:
        # v10 late: Sysmon 13 registry value set on an autostart location
        # (Run / RunOnce, Winlogon Userinit / Shell). The largest unparsed
        # family on the 20 OTRF captures was Sysmon 12/13 registry events.
        # Counted with persistence (persist_events), job_name = the key.
        tobj = data.get("TargetObject", "")
        if re.search(r"(?i)\\CurrentVersion\\Run(Once)?(Ex)?\\|\\Winlogon\\(Userinit|Shell)$", tobj):
            return [_ev(1006, fmt, n, user, day, activity="create", job_name=tobj,
                        persist_kind="registry_autostart",
                        process=data.get("Image", "").split("\\")[-1])]
        return []
    if sysmon and eid == 20:
        # REAL-3 P4: WMI permanent event consumer (Sysmon 20). Command Line
        # and Script consumers run code when their filter fires (T1546.003);
        # the built-in log consumer type is not a command or script.
        kind = (data.get("Type") or "").strip().strip('"').lower()
        dest = (data.get("Destination") or "").strip().strip('"')
        if kind not in ("command line", "script") or not dest:
            return []
        return [_ev(1007, fmt, n, user, day, activity="wmi_consumer", process="wmiprvse.exe",
                    cmd_line=dest[:8192], job_name=(data.get("Name") or "").strip().strip('"'))]
    if sysmon and eid == 11:
        fn = data.get("TargetFilename", "")
        return [_ev(1001, fmt, n, user, day, activity="create", file_name=fn,
                    archive=bool(re.search(r"(?i)\.(zip|7z|rar|tar|gz|cab)$", fn)))]
    if sysmon and eid == 3:
        return [_ev(4001, fmt, n, user, day, src_ip=data.get("SourceIp", ""),
                    dst_ip=data.get("DestinationIp", ""), bytes_out=0)]
    return []


def parse_okta(line: str, n: int) -> list:
    """Okta System Log event JSON (identity provider sign-ins)."""
    d = json.loads(line)
    et = d.get("eventType", "")
    if not et.startswith("user.session.start") and not et.startswith("user.authentication"):
        return []
    res = (d.get("outcome") or {}).get("result", "")
    return [_ev(3002, "okta", n, (d.get("actor") or {}).get("alternateId", ""),
                _day(d.get("published", "")),
                status="success" if res == "SUCCESS" else "failure",
                src_ip=((d.get("client") or {}).get("ipAddress") or ""))]


# v10 late additions: three more real public formats.

_AUTH = re.compile(r"^(\w{3})\s+(\d+)\s[\d:]+\s+(\S+)\s+(sshd|sudo)(\(pam_unix\))?(?:\[(\d+)\])?:\s+(.*)$")
# pam_unix failure, both layouts seen in public auth logs (loghub OpenSSH
# "sshd[pid]: pam_unix(sshd:auth): authentication failure; ..." and older
# "sshd(pam_unix)[pid]: authentication failure; ...").
_PAM_FAIL = re.compile(r"^(?:pam_unix\(sshd:auth\):\s*)?authentication failure;.*?rhost=(\S*)(?:\s+user=(\S+))?\s*$")
_SSHD = re.compile(r"^(Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+) port \d+")
_SUDO = re.compile(r"^\s*(\S+) : .*?USER=(\S+) ; COMMAND=(.+)$")
_MON = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def parse_linux_auth(line: str, n: int, year: int) -> list:
    """Linux auth.log / secure (syslog, RFC 3164 header): sshd logons
    (Authentication 3002) and sudo commands (Process Activity 1007 with
    the command line, elevated=True)."""
    m = _AUTH.match(line.strip())
    if not m:
        return []
    mon, dd, host, prog, _pam, pid, msg = m.groups()
    day = f"{year:04d}-{_MON[mon]:02d}-{int(dd):02d}"
    hh = int(line.strip().split()[2].split(":")[0])
    if prog == "sshd":
        s = _SSHD.match(msg)
        if s:
            ok = s.group(1) == "Accepted"
            return [_ev(3002, "linux_auth", n, s.group(3), day,
                        status="success" if ok else "failure", src_ip=s.group(4),
                        hour=hh, auth_host=host, auth_pid=pid or "", auth_via="sshd")]
        p = _PAM_FAIL.match(msg)
        if p:
            # v10: a pam_unix failure is the same attempt sshd logs as
            # "Failed password" when sshd logs it. dedupe_pam() drops it
            # whenever the same (host, pid) has an sshd line.
            return [_ev(3002, "linux_auth", n, p.group(2) or "", day,
                        status="failure", src_ip=p.group(1), hour=hh,
                        auth_host=host, auth_pid=pid or "", auth_via="pam")]
        return []
    s = _SUDO.match(msg)
    if not s:
        return []
    cmd = s.group(3).strip()
    argv0 = cmd.split()[0].rsplit("/", 1)[-1]
    return [_ev(1007, "linux_auth", n, s.group(1), day, process=argv0,
                cmd_line=" ".join([argv0] + cmd.split()[1:]), elevated=True,
                elev_process="sudo")]


def parse_gcp_audit(line: str, n: int) -> list:
    """Google Cloud Audit Logs (LogEntry with protoPayload AuditLog):
    API Activity 6003, operation = service prefix : methodName."""
    d = json.loads(line)
    pp = d.get("protoPayload") or {}
    if "AuditLog" not in str(pp.get("@type", "")) or "methodName" not in pp:
        return []
    user = (pp.get("authenticationInfo") or {}).get("principalEmail", "")
    svc = str(pp.get("serviceName", "")).split(".")[0]
    code = int((pp.get("status") or {}).get("code", 0) or 0)
    return [_ev(6003, "gcp_audit", n, user, _day(d.get("timestamp", "")),
                api_operation=f"{svc}:{pp['methodName']}",
                status="failure" if code else "success",
                request=pp.get("request") or {})]


def parse_ecs(line: str, n: int) -> list:
    """Elastic Common Schema (ECS) JSON, as written by Elastic Agent /
    Winlogbeat / Auditbeat / Filebeat cloud modules: event.category
    process -> 1007, authentication -> 3002, network -> 4001, file ->
    1001 (access = read, creation = create, else update; an archive
    creation is also an archive event); event.action
    scheduled-task-created (Winlogbeat 4698) -> 1006; a cloud module
    record (event.module aws/gcp/azure with event.action) -> 6003."""
    d = json.loads(line)
    ev = d.get("event") or {}
    cats = ev.get("category") or []
    cats = [cats] if isinstance(cats, str) else cats
    user = (d.get("user") or {}).get("name", "")
    day = _day(d.get("@timestamp", ""))
    out = []
    if "process" in cats:
        pr = d.get("process") or {}
        out.append(_ev(1007, "ecs", n, user, day, process=pr.get("name", ""),
                       cmd_line=pr.get("command_line", "")))
    if "authentication" in cats:
        lt = str(((d.get("winlog") or {}).get("event_data") or {}).get("LogonType", ""))
        ts = str(d.get("@timestamp", ""))
        hour = int(ts[11:13]) if len(ts) >= 13 and ts[11:13].isdigit() else None
        out.append(_ev(3002, "ecs", n, user, day, logon_type=lt, hour=hour,
                       status="failure" if ev.get("outcome") == "failure" else "success"))
    if str(ev.get("code", "")) == "10" and "process" not in cats:
        # Sysmon EID 10 (ProcessAccess) as shipped by Winlogbeat.
        ed = (d.get("winlog") or {}).get("event_data") or {}
        out.append(_ev(1007, "ecs", n, user, day, activity="open",
                       target_process=str(ed.get("TargetImage", "")).split("\\")[-1].lower(),
                       granted_access=str(ed.get("GrantedAccess", "")),
                       process=str(ed.get("SourceImage", "")).split("\\")[-1]))
    if "file" in cats:
        f = d.get("file") or {}
        types = ev.get("type") or []
        types = [types] if isinstance(types, str) else types
        act = "read" if "access" in types else ("create" if "creation" in types else "update")
        fn = f.get("path") or f.get("name", "")
        out.append(_ev(1001, "ecs", n, user, day, activity=act, file_name=fn,
                       archive=act == "create" and bool(re.search(r"(?i)\.(zip|7z|rar|tar|gz|cab)$", fn))))
    if ev.get("action") == "scheduled-task-created":
        task = ((d.get("winlog") or {}).get("event_data") or {}).get("TaskName", "")
        out.append(_ev(1006, "ecs", n, user, day, activity="create", job_name=task))
    if d.get("cloud") and ev.get("action") and ev.get("module") in ("aws", "gcp", "azure"):
        prov = ev.get("provider") or ev.get("module")
        out.append(_ev(6003, "ecs", n, user, day,
                       api_operation=f"{str(prov).split('.')[0]}:{ev['action']}",
                       status="failure" if ev.get("outcome") == "failure" else "success",
                       request={}))
    if "network" in cats:
        dst = d.get("destination") or {}
        out.append(_ev(4001, "ecs", n, user, day, dst_ip=dst.get("ip", ""),
                       bytes_out=int((d.get("source") or {}).get("bytes", 0) or 0)))
    return out


# v10 late: CEF (ArcSight Common Event Format) and LEEF (IBM QRadar Log
# Event Extended Format), the two vendor-neutral syslog envelopes most
# firewalls, VPNs, WAFs and proxies can emit. One key map for both.
_CEF = re.compile(r"CEF:(\d+)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|"
                  r"((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|(.*)$")
_LEEF = re.compile(r"LEEF:(\d(?:\.\d)?)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(?:((?:0x|x)[0-9A-Fa-f]{1,4}|[^\t])\|)?(.*)$")
_CEF_KV = re.compile(r"(\w+)=((?:[^=\\]|\\.)*?)(?=\s+\w+=|$)")
_AUTH_WORDS = re.compile(r"(?i)\b(log ?on|log ?in|auth\w*|sign-?in|vpn user)\b")


def _envelope_events(fmt: str, name: str, kv: dict, n: int, year: int) -> list:
    user = kv.get("suser") or kv.get("duser") or kv.get("usrName") or kv.get("accountName") or ""
    ts = kv.get("rt") or kv.get("devTime") or kv.get("end") or ""
    if re.fullmatch(r"\d{12,13}", ts):
        day = _day(str(int(ts) / 1000))
    elif re.match(r"\d{4}-\d{2}-\d{2}", ts):
        day = ts[:10]
    else:
        m = re.match(r"(\w{3}) (\d{1,2}) (\d{4})", ts)
        day = f"{m.group(3)}-{_MON[m.group(1)]:02d}-{int(m.group(2)):02d}" if m else f"{year:04d}-01-01"
    outcome = (kv.get("outcome") or kv.get("result") or "").lower()
    cat = kv.get("cat", "") + " " + name
    src = kv.get("src", "")
    if _AUTH_WORDS.search(cat):
        return [_ev(3002, fmt, n, user, day, src_ip=src,
                    status="failure" if outcome.startswith(("fail", "deny", "reject")) else "success")]
    if kv.get("request") or kv.get("url"):
        # Field names as parse_web_access writes them, so web_to_perimeter
        # reads CEF/LEEF WAF and proxy records the same way. cn1 is the
        # HTTP status in F5 ASM / Imperva CEF; absent means unknown.
        code = kv.get("cn1", "")
        return [_ev(4002, fmt, n, user, day, src_ip=src,
                    url_path=kv.get("request") or kv.get("url"),
                    method=kv.get("requestMethod", ""),
                    status_code=int(code) if code.isdigit() else None,
                    user_agent=kv.get("requestClientApplication", ""),
                    direction="outbound" if kv.get("deviceDirection") == "1" else "inbound")]
    if kv.get("dst"):
        out_b = kv.get("out") or kv.get("srcBytes") or kv.get("bytesOut") or "0"
        return [_ev(4001, fmt, n, user, day, src_ip=src, dst_ip=kv["dst"],
                    bytes_out=int(out_b) if str(out_b).isdigit() else 0,
                    action=(kv.get("act") or kv.get("action") or "").lower())]
    return []


def parse_cef(line: str, n: int, year: int) -> list:
    m = _CEF.search(line)
    if not m:
        return []
    kv = {k: v.replace("\\=", "=").replace("\\\\", "\\").strip() for k, v in _CEF_KV.findall(m.group(8))}
    return _envelope_events("cef", m.group(6), kv, n, year)


def parse_leef(line: str, n: int, year: int) -> list:
    m = _LEEF.search(line)
    if not m:
        return []
    # LEEF 2.0 (IBM, S27): sixth header field is the attribute delimiter,
    # one character or x / 0x plus 1 to 4 hex digits. LEEF 1.0 has no
    # delimiter field and always separates attributes with a tab.
    delim = m.group(6) if m.group(1).startswith("2") else None
    if not delim:
        delim = "\t"
    elif len(delim) > 1 and delim.lower().startswith(("x", "0x")):
        delim = chr(int(delim.lower().split("x", 1)[1], 16))
    kv = {}
    for part in m.group(7).split(delim):
        if "=" in part:
            k, v = part.split("=", 1)
            kv[k.strip()] = v.strip()
    return _envelope_events("leef", m.group(5), kv, n, year)


def detect_format(line: str) -> str:
    s = line.strip()
    if not s:
        return ""
    if s.startswith("{"):
        if '"audit.k8s.io' in s:
            return "k8s_audit"
        if '"eventName"' in s and ('"acsRegion"' in s or ('"serviceName"' in s and '"userIdentity"' in s
                                                          and '"eventSource"' not in s)):
            return "actiontrail"
        if '"eventSource"' in s or '"Records"' in s:
            return "cloudtrail"
        if '"id.orig_h"' in s and '"query"' in s:
            return "zeek_dns"
        if '"id.orig_h"' in s:
            return "zeek_conn"
        if '"eventType"' in s and '"actor"' in s:
            return "okta"
        if '"protoPayload"' in s and 'AuditLog' in s:
            return "gcp_audit"
        if '"EventID"' in s and ('"Channel"' in s or '"SourceName"' in s):
            return "win_json"
        if '"@timestamp"' in s and '"event"' in s and ('"category"' in s or '"action"' in s
                                                       or '"code"' in s):
            return "ecs"
        return ""
    if s.startswith("<Event") and s.endswith("</Event>"):
        return "win_event_xml"
    if _AUDIT.match(s):
        return "auditd"
    if "CEF:" in s and _CEF.search(s):
        return "cef"
    if "LEEF:" in s and _LEEF.search(s):
        return "leef"
    if _AUTH.match(s):
        return "linux_auth"
    if _IOS.search(s):
        return "cisco_ios"
    if _CLF.match(s):
        return "web_access"
    return ""


_LINE_PARSERS = None


def parse_one(f: str, ln: str, n: int, year: int = 2026) -> list:
    """One non-auditd line of detected format f -> OCSF events ([] if it
    does not parse). Shared by normalise() and the streaming path."""
    global _LINE_PARSERS
    if _LINE_PARSERS is None:
        _LINE_PARSERS = {"k8s_audit": parse_k8s_audit, "cloudtrail": parse_cloudtrail,
                         "actiontrail": parse_actiontrail,
                         "zeek_conn": parse_zeek_conn, "zeek_dns": parse_zeek_dns,
                         "web_access": parse_web_access,
                         "win_event_xml": parse_win_event_xml, "okta": parse_okta,
                         "gcp_audit": parse_gcp_audit, "ecs": parse_ecs,
                         "win_json": parse_win_json}
    try:
        got = _LINE_PARSERS.get(f)
        if got:
            return got(ln, n)
        if f == "cisco_ios":
            return parse_cisco_ios(ln, n, year)
        if f == "linux_auth":
            return parse_linux_auth(ln, n, year)
        if f == "cef":
            return parse_cef(ln, n, year)
        if f == "leef":
            return parse_leef(ln, n, year)
    except (ValueError, KeyError, TypeError, AttributeError, SyntaxError):
        return []
    return []


def dedupe_pam(events: list) -> list:
    """Drop pam_unix failures of any (host, pid) that also has an sshd
    Accepted/Failed line: one attempt, two log lines. Measured on the
    public loghub OpenSSH_2k log; without this every failed password
    there would count twice."""
    sshd = {(e["auth_host"], e["auth_pid"]) for e in events
            if e.get("auth_via") == "sshd" and e.get("auth_pid")}
    return [e for e in events if not (e.get("auth_via") == "pam"
                                      and (e["auth_host"], e["auth_pid"]) in sshd)]


def normalise(text: str, year: int = 2026) -> dict:
    """Raw text (one source or mixed) -> OCSF events + parse accounting."""
    lines = [(i + 1, ln) for i, ln in enumerate(text.splitlines()) if ln.strip()]
    events, unparsed, fmt_count = [], [], Counter()
    audit_lines = []
    for n, ln in lines:
        f = detect_format(ln)
        if f == "auditd":
            audit_lines.append((n, ln))
            fmt_count[f] += 1
            continue
        ev = parse_one(f, ln, n, year)
        if ev:
            events += ev
            fmt_count[f] += 1
        else:
            unparsed.append(n)
    if audit_lines:
        ev, used = parse_auditd_lines(audit_lines)
        events += ev
        unparsed += [n for n, _ in audit_lines if n not in used]
    events = dedupe_pam(events)
    events.sort(key=lambda e: (e["line"], e["class_uid"]))
    return {"events": events, "lines": len(lines), "unparsed_lines": sorted(unparsed),
            "formats": dict(sorted(fmt_count.items()))}

# ---------------------------------------------------------- profile + onboard

_ATTR_OF_EVENT = {"cmd_line": "process.cmd_line"}
_LSASS = "lsass.exe"


def profile(norm: dict) -> dict:
    """What the source actually emitted, measured from its events (not
    from what the vendor says it emits)."""
    classes = Counter(e["class_uid"] for e in norm["events"])
    attrs = set()
    for e in norm["events"]:
        for k, a in _ATTR_OF_EVENT.items():
            if e.get(k):
                attrs.add(a)
        if e.get("target_process"):
            attrs.add("process_access")
        if e["class_uid"] == 4002:
            attrs.add("http_inbound" if e.get("direction") == "inbound" else "http_outbound")
        # v14: the perimeter feeds outside the eight parsers, as the event
        # vocabulary of umbra_core.perim_assemble names them (Email Activity
        # 4009; the Umbra extension classes 999001 CT entry and 999002
        # dangling record). Literal ids: perim_assemble imports this module.
        if e["class_uid"] == 4009:
            attrs.add("email_gateway")
        if e["class_uid"] in (999001, 999002):
            attrs.add("ct_feed")
    users = sorted({e["user"] for e in norm["events"] if e["user"]})
    return {"formats": norm["formats"], "lines": norm["lines"],
            "unparsed": len(norm["unparsed_lines"]),
            "classes": {str(k): v for k, v in sorted(classes.items())},
            "attrs": sorted(attrs), "entities": len(users),
            "entity_attributed_share": round(
                sum(1 for e in norm["events"] if e["user"]) / max(1, len(norm["events"])), 3)}


def onboard(text: str, year: int = 2026) -> dict:
    """The onboarding answer for one source sample: which detectors can
    run, which agent modules turn ON, which ATT&CK techniques the source
    can support, and which it cannot and why."""
    from .detectors import DETECTORS
    from .source_map import FIELD_MAP, capability_from
    norm = normalise(text, year)
    prof = profile(norm)
    classes = {int(c) for c in prof["classes"]}
    cap = capability_from(classes, set(prof["attrs"]))
    on = sorted(t for t, a in cap["per_agent"].items() if a["live"])
    off = sorted(t for t, a in cap["per_agent"].items() if a["detectors"] and not a["live"])
    techs_on = sorted({DETECTORS[d][2] for d, v in cap["per_detector"].items() if v["runnable"]})
    # API-level rules (rule_pass._api_rule) run on API Activity alone.
    api_subs = sorted(set(API_IMPAIR.values()) | {"T1686.001"}) if 6003 in classes else []
    if api_subs and "Impair Defenses" not in on:
        on = sorted(on + ["Impair Defenses"])
        off = [t for t in off if t != "Impair Defenses"]
    mapped = {c for c, _a, _n in FIELD_MAP.values() if isinstance(c, int)}
    unused = sorted(c for c in classes if c not in mapped)
    perim = perimeter_capability(classes, set(prof["attrs"]))
    subcap = sub_capability(cap, classes)
    return {"sub_pairs_supported": subcap["pairs_supported"],
            "sub_pairs_total": subcap["pairs_total"],
            "sub_pairs": subcap["supported"],"profile": prof, "detectors_runnable": cap["detectors_runnable"],
            "perimeter_detectors_runnable": perim["runnable"],
            "perimeter_detectors_total": perim["total"],
            "perimeter_modules_on": perim["modules_on"],
            "detectors_total": cap["detectors_total"],
            "agent_modules_on": on, "agent_modules_off": off,
            "techniques_supported": techs_on,
            "api_level_rules": api_subs,
            "logging_channel_live": cap["logging_channel_live"],
            "collected_no_detector": [str(c) for c in unused],
            "gaps": {d: v["missing"] for d, v in cap["per_detector"].items()
                     if not v["runnable"] and v["tactic"] in on}}


def sub_pairs_by_detector() -> dict:
    """v10: which (tactic, sub-technique) pairs each sub-emitting detector
    can produce, read from the scored rule tables (not copied). Lets
    onboarding say, per source, which sub-technique claims survive."""
    from .coverage_maps import API_MAP, ELEV_MAP, LOLBIN_MAP, PERSIST_MAP
    from .exec_cred import TACTIC_OF_DEPTH
    from .impair import TACTIC_OF_IMPAIR
    out = {}
    def put(d, t, sub):
        out.setdefault(d, set()).add((t, sub))
    for m, d in ((API_MAP, "rare_api"), (PERSIST_MAP, "rare_persist_artifact"),
                 (LOLBIN_MAP, "rule_lolbin")):
        for e in m.values():
            for t in e["tactics"]:
                put(d, t, e["sub"])
    for e in ELEV_MAP.values():
        put("rare_elev_process", e["tactics"][0], e["sub"])
    for sub, t in TACTIC_OF_DEPTH.items():
        put("rule_cred_dump" if t == "Credential Access" else "rule_interp_exec", t, sub)
    for sub, t in TACTIC_OF_IMPAIR.items():
        put("rule_impair_defense", t, sub)
    put("rule_lsass_tool", "Credential Access", "T1003.001")  # detectors.py emits this sub
    from .depth4 import DETECTOR_OF_TACTIC, TACTIC_OF_DEPTH4
    for sub, t in TACTIC_OF_DEPTH4.items():      # v14 P-DEPTH4
        put(DETECTOR_OF_TACTIC[t], t, sub)
    return {d: sorted(v) for d, v in sorted(out.items())}


def sub_capability(cap: dict, classes: set) -> dict:
    """Pairs a measured profile supports: a pair counts when its emitting
    detector is runnable, or (API-level Impair rules) when API Activity is
    present. Missing pairs are listed with the missing fields."""
    table = sub_pairs_by_detector()
    allp, ok, missing = set(), set(), {}
    for d, pairs in table.items():
        allp |= set(pairs)
        v = cap["per_detector"].get(d)
        if v and v["runnable"]:
            ok |= set(pairs)
        else:
            for p in pairs:
                missing.setdefault(p, sorted(v["missing"]) if v else ["no detector"])
    if 6003 in classes:
        for sub in set(API_IMPAIR.values()) | {"T1686.001"}:
            ok.add(("Impair Defenses", sub))
    missing = {f"{t}|{s}": m for (t, s), m in sorted(missing.items()) if (t, s) not in ok}
    allp |= {p for p in ok if p[0] == "Impair Defenses"}
    return {"pairs_supported": len(ok), "pairs_total": len(allp), "supported": sorted(f"{t}|{s}" for t, s in ok),
            "missing": missing}

# ------------------------------------------------------------- rule pass

# API-level forms of the Impair Defenses cloud rules: the same TTPs the
# cmdline rules catch from an EDR, caught from the cloud control plane.
API_IMPAIR = {
    "cloudtrail:StopLogging": "T1685.002",
    "cloudtrail:DeleteTrail": "T1685.002",
    "logging:sinks.delete": "T1685.002",
    # GCP Cloud Audit Logs methodName for deleting a log sink.
    "logging:google.logging.v2.ConfigServiceV2.DeleteSink": "T1685.002",
}


def _api_rule(e: dict) -> list:
    op = e.get("api_operation", "")
    if e.get("status") != "success":
        return []
    if op in API_IMPAIR:
        return [("rule_impair_defense", API_IMPAIR[op])]
    if op == "drsuapi:DsGetNCChanges":  # v10 late
        return [("rule_cred_dcsync", "T1003.006")]
    if op == "ec2:AuthorizeSecurityGroupIngress" and "0.0.0.0/0" in json.dumps(e.get("request", {})):
        return [("rule_impair_defense", "T1686.001")]
    return []


_ARGV0 = re.compile(r'^\s*(?:"([^"]+)"|(\S+))')


def canonical_cmd(cmd: str) -> str:
    """v10 late: the command line as the rule tables expect it, argv0 as
    a bare file name. Real 4688 / Sysmon 1 lines start with a quoted full
    path; measured on the OTRF reg-dump capture,
    '"C:\\windows\\system32\\reg.exe" save HKLM\\sam sam' missed the scored
    T1003.002 rule (anchored at ^reg). The scored generator already
    writes bare names, so this changes nothing in scoring.
    v14: delegates to umbra_core.cmdline (one implementation)."""
    from .cmdline import canonical_argv0
    return canonical_argv0(cmd)


_ENC = re.compile(r"(?i)\s-e(?:nc(?:odedcommand)?|c)?\s+([A-Za-z0-9+/=]{16,})")


def decoded_command(cmd: str) -> str:
    """v10: the text behind PowerShell -EncodedCommand (-enc, -e, -ec):
    base64 of UTF-16LE. "" when absent or not decodable. Rules run on the
    decoded text too, so encoding alone does not hide a known command.
    v14: delegates to umbra_core.cmdline (one implementation)."""
    from .cmdline import decoded_powershell
    return decoded_powershell(cmd)


def rule_pass(events: list) -> list:
    """Run the stateless RULE detectors on normalised events. Same rule
    tables the scored pipeline uses (imported, not copied). The lsass
    tool rule needs the lsass_access event too; on a cmdline-only source
    it is reported as a cmdline-only match, not an anchor."""
    from .exec_cred import CRED_RULES, EXEC_RULES
    from .exec_cred import match_subs as ec_match
    from .impair import impair_match
    from .lsass_tool import tool_variant
    from .depth4 import DETECTOR_OF_TACTIC, TACTIC_TABLES, match_subs
    # lsass_access is a per (user, day) fact, as in DayRecord: any
    # process-access event whose target is lsass.exe (Sysmon EID 10).
    # v10: same join and access-mask rule as the Aggregator, so a rule
    # anchor and the aggregated lsass_access always agree.
    guid_user = {e["proc_guid"]: e["user"] for e in events if e.get("proc_guid") and e["user"]}
    lsass_days = {(e["user"] or guid_user.get(e.get("src_guid"), ""), e["day"]) for e in events
                  if e["class_uid"] == 1007 and e.get("target_process") == _LSASS
                  and lsass_read(e.get("granted_access", ""))}
    out = []
    for e in events:
        found = []
        if e["class_uid"] == 1007 and e.get("cmd_line"):
            la = (e["user"], e["day"]) in lsass_days
            dec = decoded_command(e["cmd_line"])
            canon = canonical_cmd(e["cmd_line"])
            for text, tag in ((canon, ""), (dec, " (decoded -enc)")):
                if not text:
                    continue
                # v14: the matchers see the shared views; the plain pass
                # does not decode, so a hit is attributed to the plain text
                # or to the decoded text, never to both.
                dc = bool(tag)
                found += [("rule_impair_defense" + tag, s) for s in impair_match(text, dc)]
                found += [("rule_exec" + tag, s) for s in ec_match(EXEC_RULES, text, dc)]
                found += [("rule_cred" + tag, s) for s in ec_match(CRED_RULES, text, dc)]
                for t4 in sorted(TACTIC_TABLES):          # v14 P-DEPTH4
                    found += [(DETECTOR_OF_TACTIC[t4] + tag, s)
                              for s in match_subs(t4, text, dc)]
                # v10 late probes, measured on real captures only (not in the
                # scored tables until the next run's pre-registration):
                if re.search(r"(?i)cachedGroupPolicySettings|EnableScriptBlockLogging", text):
                    found.append(("probe_ps_logging_bypass" + tag, "T1685.001?"))
                if re.search(r"(?i)\b(outflank-)?dumpert(\.exe)?\b", text) and la:
                    found.append(("probe_lsass_dumpert" + tag, "T1003.001"))
                if tool_variant(text, dc):
                    found.append(("rule_lsass_tool" + tag if la else
                                  "rule_lsass_tool(cmdline only)" + tag, "T1003.001"))
        if e["class_uid"] == 6003:
            found += _api_rule(e)
        for det, sub in found:
            out.append({"detector": det, "sub": sub, "user": e["user"], "day": e["day"],
                        "source_format": e["source_format"], "line": e["line"]})
    return sorted(out, key=lambda h: (h["source_format"], h["line"], h["detector"], h["sub"]))


# ------------------------------------------------------------- aggregate


WORK_HOURS = (7, 19)  # [start, end) hour; a deployment input (entity time zone and shift)


def line_shape(line: str) -> str:
    """A line's template: quoted strings, IPs, numbers and hex runs
    replaced, JSON keys kept. Lines of one unknown format share a shape."""
    t = line.strip()
    if t.startswith("{"):
        # v10: a JSON event's shape is what it IS (channel / type and id
        # fields), not its key order: the first real Windows JSON dataset
        # gave three shapes that all looked like "{"@version": ...".
        try:
            d = json.loads(t)
        except ValueError:
            d = None
        if isinstance(d, dict):
            kind = [f"{k}={d[k]}" for k in ("Channel", "SourceName", "EventID", "eventType",
                                            "eventName", "type", "kind", "event_type")
                    if k in d and isinstance(d[k], (str, int))]
            if kind:
                return "json " + " ".join(kind)[:150]
            return "json keys " + ",".join(sorted(d)[:12])[:150]
    t = t[:400]
    t = re.sub(r':\s*"(?:[^"\\]|\\.)*"', ': "<s>"', t)
    t = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", t)
    t = re.sub(r"(\b\w+=)[^\s,;|^]+", r"\1<v>", t)
    t = re.sub(r"\b(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{8,}\b", "<hex>", t)
    t = re.sub(r"\d+", "<n>", t)
    return t[:160]


def unparsed_report(text: str, year: int = 2026, top: int = 5) -> dict:
    """For onboarding an unknown source: what share of lines Umbra could
    not read, and the most common shapes among them, so whoever adds the
    source sees exactly what needs a parser. Never guesses a mapping."""
    norm = normalise(text, year)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    bad = set(norm["unparsed_lines"])
    shapes = Counter(line_shape(lines[n - 1]) for n in bad if 0 < n <= len(lines))
    return {"lines": len(lines), "unparsed": len(bad),
            "unparsed_share": round(len(bad) / max(1, len(lines)), 3),
            "formats": norm["formats"],
            "top_unparsed_shapes": [{"shape": sh, "lines": c} for sh, c in shapes.most_common(top)]}


def lsass_read(mask: str) -> bool:
    """v10: an lsass handle counts as credential access only when it can
    read memory (PROCESS_VM_READ, 0x0010). Measured on the public OTRF
    Empire Mimikatz dataset: powershell.exe opened lsass with 0x1010 (the
    dump), svchost.exe with 0x1000 and 0x2000 (routine, no read). A
    missing mask (sources that do not log it) is kept as access."""
    if not mask:
        return True
    try:
        return bool(int(mask, 16) & 0x10)
    except ValueError:
        return True


class Aggregator:
    """Incremental form of aggregate(): add events one at a time, read
    the per (user, day) DayRecord fields at any point, and release
    closed days (streaming). aggregate() is this class over a list."""

    def __init__(self, work_hours: tuple = WORK_HOURS):
        self.work_hours = work_hours
        self.rows = defaultdict(Counter)
        self.apis = defaultdict(set)
        self.dests = defaultdict(set)
        self._sshd_pids = set()
        self._pam = {}
        self.guid_user = {}

    def add(self, e: dict) -> None:
        # v10: Sysmon 1 gives ProcessGuid -> user; a later Sysmon 10 from
        # that process (SourceProcessGUID) takes that user. Otherwise an
        # event with no user and no source IP is keyed to its host.
        if e.get("proc_guid") and e["user"]:
            self.guid_user[e["proc_guid"]] = e["user"]
        if not e["user"] and e.get("src_guid") in self.guid_user:
            e = dict(e, user=self.guid_user[e["src_guid"]])
        key = (e["user"] or (("host:" + e["host"]) if e.get("host") else "")
               or e.get("src_ip", "") or "?", e["day"])
        c = e["class_uid"]
        rows, wh = self.rows, self.work_hours
        via = e.get("auth_via")
        if via and e.get("auth_pid"):
            # Streaming form of dedupe_pam(): lines arrive in any order.
            hp = (e["auth_host"], e["auth_pid"])
            if via == "pam":
                if hp in self._sshd_pids:
                    return
                self._pam.setdefault(hp, []).append(key)
            else:
                self._sshd_pids.add(hp)
                for k in self._pam.pop(hp, []):
                    rows[k]["logons"] -= 1
                    rows[k]["failed_logons"] -= 1
                    for f in ("logons", "failed_logons"):
                        if rows[k][f] == 0:
                            del rows[k][f]
                    if not rows[k]:
                        del rows[k]
        if c == 3002:
            rows[key]["logons"] += 1
            if e.get("status") == "failure":
                rows[key]["failed_logons"] += 1
            elif str(e.get("logon_type", "")) == "10":
                rows[key]["rdp_logons"] += 1
            if e.get("status") != "failure" and e.get("hour") is not None \
                    and not (wh[0] <= e["hour"] < wh[1]):
                rows[key]["off_hours_logons"] += 1
        elif c == 1007 and e.get("activity") == "script":
            pass  # PowerShell 4103/4104 text: read by the rules, not an execution
        elif c == 1007 and e.get("activity") == "open":
            # v10 fix: a process-access event (Sysmon 10) is not an
            # execution; before this fix it was counted in proc_execs.
            if e.get("target_process") == _LSASS and lsass_read(e.get("granted_access", "")):
                rows[key]["lsass_access"] = 1
        elif c == 1007:
            rows[key]["proc_execs"] += 1
            if re.match(r"(?i)(pwsh|powershell)", e.get("process", "")):
                rows[key]["powershell"] += 1
        elif c == 6003:
            rows[key]["cloud_api_calls"] += 1
            self.apis[key].add(e.get("api_operation", ""))
        elif c == 1001:
            rows[key]["file_reads" if e.get("activity") == "read" else "file_mods"] += 1
            if e.get("archive"):
                rows[key]["archive_events"] += 1
        elif c == 1006:
            rows[key]["persist_events"] += 1
        elif c in (4001, 4002):
            rows[key]["egress_bytes"] += int(e.get("bytes_out", 0))
            if e.get("dst_ip"):
                self.dests[key].add(e["dst_ip"])

    def _row(self, key) -> dict:
        r = dict(self.rows[key])
        if self.apis.get(key):
            r["distinct_apis"] = len(self.apis[key])
        if self.dests.get(key):
            r["distinct_egress_dests"] = len(self.dests[key])
        return dict(sorted(r.items()))

    def result(self) -> dict:
        return {f"{k[0]}|{k[1]}": self._row(k) for k in sorted(self.rows)}

    def release_before(self, day: str) -> dict:
        """Return and drop every entity-day strictly before `day`
        (YYYY-MM-DD): the streaming watermark."""
        done = sorted(k for k in self.rows if k[1] < day)
        out = {f"{k[0]}|{k[1]}": self._row(k) for k in done}
        for k in done:
            self.rows.pop(k, None)
            self.apis.pop(k, None)
            self.dests.pop(k, None)
        return out


def aggregate(events: list, work_hours: tuple = WORK_HOURS) -> dict:
    """OCSF events -> per (user, day) DayRecord field counts, for the
    fields derivable from what was collected. Unattributed events (no
    user: proxy, netflow, ACL logs) aggregate under their source IP.
    off_hours_logons needs the event hour and a work-hours context
    (work_hours, in the timestamp's zone); events without an hour do
    not count."""
    agg = Aggregator(work_hours)
    # Batch: the whole file is known, so seed ProcessGuid -> user first
    # (exports are often newest-first: the OTRF dumpert capture lists the
    # lsass handles before the Sysmon 1 that started the process).
    agg.guid_user.update({e["proc_guid"]: e["user"] for e in events
                          if e.get("proc_guid") and e["user"]})
    for e in events:
        agg.add(e)
    return agg.result()


SAMPLES = ("auditd.log", "k8s_audit.log", "cloudtrail.json", "cisco_ios.log",
           "web_access.log", "zeek_conn.log", "zeek_dns.log", "win_events.xml", "okta.json",
           "linux_auth.log", "gcp_audit.json", "ecs_endpoint.json", "cef_firewall.log", "win_json.json",
           "leef_vpn.log")


def sample_report() -> dict:
    """Onboard every bundled sample, one source at a time, then all of them
    together: what each source alone turns on, and what the rule pass
    finds in it. Deterministic; read by run.py and the console."""
    from pathlib import Path
    base = Path(__file__).parent / "samples"
    rows, texts = {}, []
    for name in SAMPLES:
        t = (base / name).read_text()
        texts.append(t)
        o = onboard(t)
        hits = rule_pass(normalise(t)["events"])
        rows[name] = {"formats": o["profile"]["formats"], "lines": o["profile"]["lines"],
                      "unparsed": o["profile"]["unparsed"],
                      "classes": o["profile"]["classes"], "attrs": o["profile"]["attrs"],
                      "detectors": f"{o['detectors_runnable']}/{o['detectors_total']}",
                      "perimeter_detectors": f"{o['perimeter_detectors_runnable']}/{o['perimeter_detectors_total']}",
                      "perimeter_modules_on": o["perimeter_modules_on"],
                      "agent_modules_on": o["agent_modules_on"],
                      "api_level_rules": o["api_level_rules"],
                      "sub_pairs": f"{o['sub_pairs_supported']}/{o['sub_pairs_total']}",
                      "unparsed_shapes": unparsed_report(t)["top_unparsed_shapes"],
                      "collected_no_detector": o["collected_no_detector"],
                      "rule_hits": [f"{h['sub']} {h['detector']} line {h['line']}" for h in hits]}
    allo = onboard("\n".join(texts))
    aud = (base / "auditd.log").read_text()
    fwd = "\n".join(ln for ln in aud.splitlines() if ":4151)" not in ln)
    web = (base / "web_access.log").read_text()
    return {"per_source": rows,
            "web_to_perimeter": web_to_perimeter(normalise(web)["events"]),
            "combined": {"detectors": f"{allo['detectors_runnable']}/{allo['detectors_total']}",
                         "perimeter_detectors": f"{allo['perimeter_detectors_runnable']}/{allo['perimeter_detectors_total']}",
                         "perimeter_modules_on": allo["perimeter_modules_on"],
                         "agent_modules_on": allo["agent_modules_on"],
                         "agent_modules_off": allo["agent_modules_off"],
                         "sub_pairs": f"{allo['sub_pairs_supported']}/{allo['sub_pairs_total']}",
                         "logging_channel_live": allo["logging_channel_live"]},
            "receipt_from_raw": {"auditd_host_only": receipt_metrics(aud),
                                 "auditd_with_forwarded_copy_one_event_dropped": receipt_metrics(aud, fwd),
                                 "cisco_ios": receipt_metrics((base / "cisco_ios.log").read_text())}}

# ------------------------------------------------------- receipt metrics
# The LOGGING channel reads pipeline receipt metrics, not event content
# (source_map RECEIPT fields). Two of them can be derived from the raw
# lines themselves when the format carries a sequence number: auditd's
# event serial (msg=audit(ts:SERIAL)) and the Cisco IOS syslog sequence
# number ("<pri>SEQ: ..."). Given a second copy of the same stream (the
# off-host forwarder's), the forwarded count and the interior records
# missing from the copy follow too. Caveat stated plainly: an auditd
# serial gap means loss only if every audit event is forwarded; with
# rules that filter at the source, gaps are expected and the forwarded
# copy comparison is the reliable signal.

_IOS_SEQ = re.compile(r"^<\d+>(\d+):")


def seq_of_line(line: str, year: int = 2026):
    """((stream, day), sequence number) for a line that carries one
    (auditd serial, per node when the node= prefix is present; Cisco IOS
    syslog sequence number), else None. Shared by batch and stream."""
    s = line.strip()
    m = _AUDIT.match(s)
    if m:
        node = audit_node(s)
        return ((("auditd:" + node) if node else "auditd", _day(m.group(2))), int(m.group(3)))
    m = _IOS_SEQ.match(s)
    if m and _IOS.search(s):
        mon, dd = _IOS.search(s).groups()[:2]
        return (("cisco_ios", f"{year:04d}-{_MON[mon]:02d}-{int(dd):02d}"), int(m.group(1)))
    return None


def _seq_numbers(text: str, year: int) -> dict:
    """(stream, day) -> sorted list of sequence numbers seen."""
    out = defaultdict(set)
    for ln in text.splitlines():
        got = seq_of_line(ln, year)
        if got:
            out[got[0]].add(got[1])
    return {k: sorted(v) for k, v in out.items()}


def receipt_from_seq(host: dict, fwd: dict | None = None) -> dict:
    """receipt_metrics() arithmetic over (stream, day) -> numbers maps."""
    out = {}
    for key in sorted(host):
        seq = sorted(host[key])
        gaps = [b - a - 1 for a, b in zip(seq, seq[1:])]
        row = {"vol_log_events": len(seq), "seq_gap_max": max(gaps, default=0)}
        if fwd is not None:
            f = set(fwd.get(key, []))
            row["fwd_log_events"] = len(f)
            if f:
                lo, hi = min(f), max(f)
                row["recon_missing_interior"] = sum(1 for x in seq if lo < x < hi and x not in f)
            else:
                row["recon_missing_interior"] = 0
        out[f"{key[0]}|{key[1]}"] = row
    return out


def receipt_metrics(host_text: str, fwd_text: str = "", year: int = 2026) -> dict:
    """Per (format, day): vol_log_events (distinct sequence numbers on
    the host copy), seq_gap_max (largest jump between consecutive
    numbers, minus 1), and with a forwarded copy fwd_log_events and
    recon_missing_interior (host numbers strictly between the forwarded
    copy's first and last that the copy lacks)."""
    host = _seq_numbers(host_text, year)
    fwd = _seq_numbers(fwd_text, year) if fwd_text else None
    return receipt_from_seq(host, fwd)


# ------------------------------------------------------- perimeter side
# The perimeter world (perimeter.py) reads per-actor feature dicts, not
# DayRecords. Which OCSF input each perimeter detector needs, by what its
# features are made of. "ct_feed" and "email_gateway" are sources outside
# the eight parsers above (CT log monitor, mail gateway / OCSF Email
# Activity 4009) and are reported as such.
PERIM_NEEDS = {
    "http_inbound": ("P_WAF_VULN", "P_WAF_404", "P_WAF_FP", "P_HOSTHDR_NEW"),
    "4001": ("P_NET_SWEEP", "P_TTL", "P_NET_FIRSTSEEN", "P_BEACON", "P_TOR", "P_EGRESS_NEW"),
    "4003": ("P_AXFR", "P_DNS_NX", "P_PTR", "P_DNS_TUNNEL", "P_DGA"),
    "email_gateway": ("P_SMTP_HARVEST", "P_SMTP_DHA", "P_SMTP_VRFY", "P_MAIL_LOOK", "P_MAIL_NRD",
                      "P_MAIL_INTENT", "P_IMPERSONATE", "P_SND_NEW_ACCT", "P_VENDOR_INFRA",
                      "P_VENDOR_LANG", "P_ACCT_MAILLINK"),
    "ct_feed": ("P_CT_LOOK", "P_CT_NRD", "P_CT_ISSUER", "P_DANGLING"),
    "http_outbound": ("P_PX_DANGLING_SERVED", "P_PX_NRD", "P_PX_LOOK", "P_PX_PAYLOAD", "P_ACCT_NEW",
                      "P_TLS_SELF", "P_WEBSVC_NEWACCT", "P_EXFIL_VOL", "P_EXFIL_NEWDEST"),
}


def perimeter_capability(classes: set, attrs: set) -> dict:
    from .perimeter import _det_table, tactic_of
    have = {k for k in PERIM_NEEDS if (k.isdigit() and int(k) in classes) or k in attrs}
    ok = sorted(d for k in have for d in PERIM_NEEDS[k])
    table = {d["id"]: d for d in _det_table()}
    assert set().union(*PERIM_NEEDS.values()) == set(table), "every perimeter detector mapped"
    mods = set()
    for d in ok:
        try:
            mods.add(tactic_of(table[d]["sub"](None, None)))
        except Exception:  # sub depends on the record; classify by channel
            mods.add("Reconnaissance" if table[d]["channel"] in ("net", "dns_auth") else "Resource Development")
    return {"runnable": len(ok), "total": len(table), "detectors": ok,
            "modules_on": sorted(mods)}


# OWASP-CRS-style request signatures (frozen, small, public knowledge):
# exploit / sensitive-file probes vs fingerprinting probes.
WAF_VULN = re.compile(r"(?i)(/\.env\b|/\.git/|wp-login\.php|/etc/passwd|\.\./|union(\s|%20|\+)+select|"
                      r"<script|%3cscript|/cgi-bin/|/phpmyadmin|/actuator/|/vendor/phpunit|"
                      r"(%27|')(\s|%20|\+)*or(\s|%20|\+)+\d+=\d+)")  # v10: SQL tautology
WAF_FP = re.compile(r"(?i)(/server-status|/phpinfo|/\.well-known/security\.txt|/version\b|/api/swagger)")
CRAWLER_UA = re.compile(r"(?i)(googlebot|bingbot|duckduckbot|applebot|yandexbot)")


def web_to_perimeter(events: list) -> dict:
    """Inbound HTTP Activity -> perimeter feature dicts per (net:/24,
    day), the same feature names perimeter.py's net-channel detectors
    read (waf_req, waf_404, waf_vuln, waf_fingerprint, host_header_org).
    Our own server's log, so host_header_org = 1. A crawler user agent
    is only a CLAIM (verifying it needs reverse DNS); it is counted,
    never used to suppress."""
    rows = defaultdict(Counter)
    for e in events:
        if e["class_uid"] != 4002 or e.get("direction") != "inbound":
            continue
        net = "net:" + ".".join(e.get("src_ip", "0.0.0.0").split(".")[:3]) + ".0/24"
        k = (net, e["day"])
        rows[k]["waf_req"] += 1
        rows[k]["host_header_org"] = 1
        if e.get("status_code") == 404:
            rows[k]["waf_404"] += 1
        if WAF_VULN.search(e.get("url_path", "")):
            rows[k]["waf_vuln"] += 1
        if WAF_FP.search(e.get("url_path", "")):
            rows[k]["waf_fingerprint"] += 1
        if CRAWLER_UA.search(e.get("user_agent", "")):
            rows[k]["claimed_crawler_ua"] += 1
    from .perimeter import _det_table
    raw = {d["id"]: d["raw"] for d in _det_table() if d["id"] in ("P_WAF_VULN", "P_WAF_404", "P_WAF_FP")}
    out = {}
    for (net, day) in sorted(rows):
        f = dict(sorted(rows[(net, day)].items()))
        rec = SimpleNamespace(key=net, f=f, s={})
        scores = {d: round(fn(rec, {}), 3) for d, fn in sorted(raw.items())}
        out[f"{net}|{day}"] = {"features": f, "raw_scores": scores}
    return out


def auth_to_perimeter(events: list) -> dict:
    """v10: Authentication events keyed by SOURCE (per net:/24, day), the
    view a password spray needs. Umbra's endpoint entities are users, so a
    spray against 28 accounts arrives as 28 entities with a few failures
    each (measured on the public loghub OpenSSH_2k log). Features only:
    auth_fail, auth_accounts (distinct users failed), auth_success (users
    that also succeeded from that /24 the same day). NOT scored; the
    perimeter detector that would read them is pre-registered as R10."""
    rows, accts, ok = defaultdict(Counter), defaultdict(set), defaultdict(set)
    for e in events:
        ip = e.get("src_ip", "")
        if e["class_uid"] != 3002 or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip or ""):
            continue
        k = ("net:" + ".".join(ip.split(".")[:3]) + ".0/24", e["day"])
        if e.get("status") == "failure":
            rows[k]["auth_fail"] += 1
            accts[k].add(e["user"] or "?")
        else:
            ok[k].add(e["user"] or "?")
    out = {}
    for k in sorted(set(rows) | set(ok)):
        f = dict(rows[k])
        f["auth_accounts"] = len(accts[k])
        f["auth_success"] = len(ok[k] & accts[k])
        out[f"{k[0]}|{k[1]}"] = dict(sorted(f.items()))
    return out


def estimate_field_offsets(text: str) -> dict:
    """v10 (Claude, Day 4 continuation, late): estimate the
    clock offset of a non-UTC time field from events that describe the
    same process start in two sources (Security 4688 NewProcessName and
    Sysmon 1 Image with UtcTime). Returns {field: {"offset_h": h,
    "pairs": n, "agree": share}} using the modal half-hour offset. A
    deployment applies it only when pairs >= 3 and agree >= 0.8."""
    from collections import Counter, defaultdict
    from datetime import datetime as _dt

    def _p(s):
        for f in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
            try:
                return _dt.strptime(s, f)
            except ValueError:
                pass
        return None
    s1, s4 = defaultdict(list), defaultdict(list)
    for ln in text.splitlines():
        if not ln.startswith("{") or '"EventID"' not in ln:
            continue
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if d.get("EventID") == 1 and "Sysmon" in str(d.get("SourceName", "")) and _p(str(d.get("UtcTime"))):
            s1[str(d.get("Image", "")).lower()].append(_p(str(d["UtcTime"])))
        elif d.get("EventID") == 4688:
            for fld in ("@timestamp", "EventTime", "TimeCreated"):
                if d.get(fld) and _p(str(d[fld])):
                    s4[(fld, str(d.get("NewProcessName", "")).lower())].append(_p(str(d[fld])))
                    break
    offs = defaultdict(Counter)
    for (fld, img), ts in s4.items():
        for t in ts:
            if s1.get(img):
                u = min(s1[img], key=lambda x: abs((t - x).total_seconds()))
                offs[fld][round((t - u).total_seconds() / 1800) / 2] += 1
    out = {}
    for fld, c in sorted(offs.items()):
        h, n = c.most_common(1)[0]
        tot = sum(c.values())
        out[fld] = {"offset_h": h, "pairs": tot, "agree": round(n / tot, 3)}
    return out

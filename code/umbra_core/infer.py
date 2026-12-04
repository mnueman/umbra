"""v12 (Claude, Day 4 3 AM reply, 2026-12-03): onboarding for a source Umbra has NEVER seen.

Moses, Dec 2 2026 4:06 PM (TOP PRIORITY): "teams ... come to me with
whatever their log source is ... it could be literally anything ... the
code ... needs to be able to take any sort of log source, because I don't
even know what it's going to be ... It scans over whatever the hell log
source or log type it is. It says, okay, these are the TTPs that we can
detect via the logs ... those modules for the agent is turned on."

v10's ocsf.py onboards 15 KNOWN formats (one hand-written parser each). A
line in any other format was counted "unparsed" and the source got zero
coverage. This module is the path for everything else:

  raw lines --sniff()--> container (json | kv | csv | delimited | syslog_kv)
            --records()--> flat {field: string} records (nested JSON is
                           flattened to dotted paths; header-less
                           delimited columns are named col0..colN)
            --infer_fields()--> per field: value-type votes over EVERY
                           record (ipv4, port, epoch, iso time, url, http
                           method, status, email, action word, ...), plus
                           a key-name lexicon vote
            --propose_mapping()--> role -> field, with per-role confidence,
                           the OCSF class(es) the roles support, unmapped
                           fields listed, a sha256 over the canonical
                           mapping, status PROPOSED
            --apply_mapping(approval=<sha256>)--> OCSF event dicts in the
                           same shape as ocsf._ev, so ocsf.profile,
                           source_map.capability_from, ocsf.aggregate and
                           agnostic.py all run on them unchanged

Hard rules this module keeps:
- Deterministic: no clock, no randomness, no model call. Ties break on
  field name. The same sample gives the same mapping hash, byte for byte.
- The mapping is CONFIG, not a run-time decision: apply_mapping refuses
  a mapping whose approval token is not its own sha256 (a human approves
  the hash; an LLM may at most suggest edits that this code re-validates).
- Never claims what it did not see: a role is assigned only when its
  value-type share clears ROLE_MIN_SHARE; below that it is listed as
  "needs review" and the role stays unmapped, so no detector that needs it
  turns on.
- Unknown or unmappable fields degrade safely: they are reported as
  collected-unmapped, never dropped silently, never guessed into a role.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter
from datetime import datetime, timezone

INFER_VERSION = "infer-1.2.1"   # 1.2.0: source-level auth evidence, vendor key prefixes   # 1.1.0: W3C #Fields, slash dates, null tokens, vocabulary (UNKNOWN-FORMATS-1); 1.1.1 (post-judge): DOMAIN\\user, spaced headers
_DATE_TYPES = ("date", "iso_ts", "epoch_s", "epoch_ms", "syslog_ts", "slash_ts", "slash_date")
ROLE_MIN_SHARE = 0.80    # a role needs >= 80% of non-empty values of the right type
SAMPLE_MAX = 5000        # records profiled per field (first N, in file order)

# ------------------------------------------------------------ value types

_RX = {
    "ipv4": re.compile(r"^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$"),
    "ipv6": re.compile(r"^[0-9A-Fa-f:]{2,39}$"),
    "mac": re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"),
    # REAL-NET-2: Argus / NetFlow / firewall exports write 2011/08/16 13:51:24.049047
    "iso_ts": re.compile(r"^\d{4}([-/])\d{2}\1\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$"),
    "date": re.compile(r"^\d{4}-\d{2}-\d{2}$"),
    # UNKNOWN-FORMATS-1: 02/11/2026 08:02:22 and 11/02/26 (order decided per field, see _date_order)
    "slash_ts": re.compile(r"^\d{1,2}/\d{1,2}/(\d{4}|\d{2})[ T:]\d{1,2}:\d{2}(:\d{2})?(\.\d+)?$"),
    "slash_date": re.compile(r"^\d{1,2}/\d{1,2}/(\d{4}|\d{2})$"),
    "clock": re.compile(r"^\d{2}:\d{2}:\d{2}(\.\d+)?$"),
    "syslog_ts": re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}$"),
    "int": re.compile(r"^-?\d+$"),
    "float": re.compile(r"^-?\d+\.\d+$"),
    "url": re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^\s]+$"),
    "path": re.compile(r"^/[^\s]*$"),
    "email": re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$"),
    "http_method": re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)$"),
    "proto": re.compile(r"^(?i:tcp|udp|icmp|icmpv6|gre|esp|sctp)$"),
    "outcome": re.compile(r"^(?i:accept(ed)?|allow(ed)?|permit(ted)?|deny|denied|drop(ped)?|reject(ed)?|"
                          r"block(ed)?|success(ful)?|succeeded|fail(ed|ure)?|ok|error|pass(ed)?|nodata|skipdata)$"),
    "dotted_action": re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$"),
    "fqdn": re.compile(r"^(?=.{4,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}\.?$"),
    "uuid": re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"),
    "word": re.compile(r"^[A-Za-z][A-Za-z0-9_.@-]{0,63}$"),
    # Windows / firewall user-ID style DOMAIN\\user (Palo Alto, Windows events, NTLM)
    "domain_user": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\\[A-Za-z0-9_.$@-]{1,64}$"),
}
_SHELLISH = re.compile(r"(?i)(\s-{1,2}\w|\s/\w|\b(cmd|powershell|bash|sh|python|curl|wget|copy|"
                       r"no|show|conf(ig)?|set|delete|kubectl)\b.*\s)")


def value_types(v: str) -> set:
    """Every type a single string value is consistent with (deterministic)."""
    s = v.strip()
    out = set()
    if not s:
        return out
    for name, rx in _RX.items():
        if rx.match(s):
            out.add(name)
    if "ipv6" in out and (":" not in s or s.count(":") < 2):
        out.discard("ipv6")
    if "int" in out:
        n = int(s)
        if 0 <= n <= 65535:
            out.add("port_range")
        if 100 <= n <= 599:
            out.add("http_status")
        if 946684800 <= n <= 4102444800:          # 2000-01-01 .. 2100-01-01 in seconds
            out.add("epoch_s")
        if 946684800000 <= n <= 4102444800000:    # same window in ms
            out.add("epoch_ms")
        if n >= 0:
            out.add("count")
    if "float" in out and 946684800 <= float(s) <= 4102444800:
        out.add("epoch_s")
    if " " in s and len(s) >= 6 and _SHELLISH.search(" " + s):
        out.add("command")
    if "fqdn" in out and "ipv4" in out:
        out.discard("fqdn")
    return out

# ------------------------------------------------------------ key lexicon
# Normalised key (lowercase, non-alnum stripped) -> role votes. Public
# vocabulary from OCSF, ECS, CEF, Zeek, AWS VPC Flow Logs, FortiGate kv,
# GitHub/Okta audit logs. A key vote alone never assigns a role: the
# value type must agree (see _ROLE_TYPES).
_LEX = [
    ("time", r"^(ts|time|timestamp|ts_iso|eventtime|event_time|date_time|datetime|start|starttime|"
             r"first|firstswitched|created|createdat|published|logtime|receivedat|generatedat|"
             r"requesttime|ttime|eventtimestamp|time_generated|occurred|occurredat|at|when|"
             r"creationtime|timeiso8601|edgestarttimestamp|requestreceivedtimestamp)$"),
    ("time_date", r"^(date|day|eventdate|logdate)$"),
    ("time_clock", r"^(clock|hhmmss|eventclock)$"),
    ("user", r"^(user|username|usr|uid|actor|actorlogin|actorname|principal|principalid|login|account|"
             r"accountname|userid|useridentity|subject|subjectusername|targetuser|srcuser|suser|"
             r"duser|identity|email|actoremail|by|operator|admin|clientuser|remoteuser|csusername|"
             r"userprincipalname|upn|who|loginname|logonname|accountid)$"),
    ("src_ip", r"^(src|srcip|srcaddr|sourceip|sourceaddress|sa|clientip|client|cip|remoteaddr|remoteip|"
               r"idorigh|origh|actorip|ipaddress|ip|callerip|requestip|from|fromip|peerip|srchost)$"),
    ("dst_ip", r"^(dst|dstip|dstaddr|destip|destinationip|destinationaddress|da|serverip|sip|"
               r"idresph|resph|targetip|toip|to|upstreamip|remotehost|dsthost)$"),
    ("src_port", r"^(srcport|sport|sp|sourceport|clientport|idorigp|origp|spt)$"),
    ("dst_port", r"^(dstport|dport|msgdport|dp|destport|destinationport|serverport|idrespp|respp|port|dpt)$"),
    ("proto", r"^(proto|protocol|pr|ipproto|transport|prot)$"),
    ("bytes_out", r"^(bytes|byt|ibyt|bytesout|sentbyte|sentbytes|outbytes|origbytes|bytessent|"
                  r"requestbytes|reqbytes|txbytes|out|sizeout|uploadbytes|cs_bytes|csbytes|uploaded|"
                  r"srcbytes|sbytes|origipbytes)$"),
    ("bytes_in", r"^(bytesin|rcvdbyte|rcvdbytes|inbytes|respbytes|bytesreceived|responsebytes|"
                 r"rxbytes|size|sizein|downloadbytes|sc_bytes|scbytes|contentlength|bodybytes|"
                 r"dstbytes|dbytes|respipbytes)$"),
    # REAL-NET-3 O1: Argus / NetFlow name the flow total TotBytes; bytes back
    # = total - out when the source gives no explicit reply byte count
    ("bytes_total", r"^(totbytes|totalbytes|bytestotal|flowbytes)$"),
    ("packets", r"^(packets|pkts|ipkt|sentpkt|packetsout|outpkts|npkts|totpkts|totalpackets)$"),
    ("outcome", r"^(action|result|outcome|status|disposition|verdict|decision|logstatus|eventoutcome|"
                r"authresult|auth|success)$"),
    ("http_method", r"^(method|httpmethod|requestmethod|verb|csmethod|reqmethod)$"),
    ("url", r"^(url|uri|requesturi|requesturl|path|requestpath|target|fullurl|link|cs_uri|csuristem|"
            r"location|href|fetchurl|pageurl)$"),
    ("status_code", r"^(statuscode|httpstatus|code|responsecode|scstatus|respcode|status|httpcode|responsestatus)$"),
    ("user_agent", r"^(useragent|ua|agent|httpuseragent|csuseragent|browser)$"),
    ("api_operation", r"^(action|operation|eventname|event|eventtype|api|method|operationname|"
                      r"activity|methodname|actionname|verb|type|what)$"),
    ("resource", r"^(repo|repository|resource|object|objectref|target|team|org|organization|"
                 r"resourcename|objectname|bucket|project|namespace|ns)$"),
    ("cmd_line", r"^(cmd|command|cmdline|commandline|processcommandline|args|cli|commandtext|"
                 r"configcommand|input)$"),
    ("change_ref", r"^(chg|change|changeid|changeref|ticket|ticketid|cr|crid|changeticket|changerequest|rfc)$"),
    ("process", r"^(process|proc|image|processname|exe|program|app|application|appname)$"),
    ("query", r"^(query|qname|dnsquery|questionname|domain|queryname)$"),
    ("host", r"^(host|hostname|device|devicename|computer|node|dvchost|switch|router|sensor|"
             r"observer|agentname|devname|dvc|crawler|crawlerid|worker|fetcher|spider|agentid)$"),
]
_LEX = [(r, re.compile(x)) for r, x in _LEX]

# Role -> value types that satisfy it (any one). Order matters only for
# the confidence report.
_ROLE_TYPES = {
    "time": ("iso_ts", "epoch_s", "epoch_ms", "syslog_ts", "slash_ts"),
    "time_date": ("date", "slash_date"),
    "time_clock": ("clock",),
    "user": ("email", "word", "domain_user"),
    "src_ip": ("ipv4", "ipv6"),
    "dst_ip": ("ipv4", "ipv6", "fqdn"),
    "src_port": ("port_range",),
    "dst_port": ("port_range",),
    "proto": ("proto", "int"),
    "bytes_out": ("count",),
    "bytes_in": ("count",),
    "bytes_total": ("count",),
    "packets": ("count",),
    "outcome": ("outcome", "http_status"),
    "http_method": ("http_method",),
    "url": ("url", "path"),
    "status_code": ("http_status",),
    "user_agent": ("word", "command", "free"),
    "api_operation": ("dotted_action", "word", "free"),
    "resource": ("word", "path", "free"),
    "cmd_line": ("command", "free", "word"),
    "process": ("word", "path"),
    "change_ref": ("word",),
    "query": ("fqdn",),
    "host": ("word", "fqdn"),
}
# Roles a VALUE TYPE alone may assign when no key matched (header-less
# data). Only types that are unambiguous enough to name a role.
_TYPE_ONLY = {"iso_ts": "time", "epoch_s": "time", "slash_ts": "time", "url": "url", "http_method": "http_method",
              "email": "user", "command": "cmd_line", "domain_user": "user"}


def _norm_key(k: str) -> str:
    return re.sub(r"[^a-z0-9_]", "", k.lower().split(".")[-1]).replace("_", "")


_VENDOR_PREFIX = re.compile(r"^(client|server|edge|origin|http|request|req|response|resp|event|log|cs|sc)(?=[a-z])")


def _key_roles(k: str) -> list:
    nk = _norm_key(k)
    full = re.sub(r"[^a-z0-9]", "", k.lower())
    out = [r for r, rx in _LEX if rx.match(nk) or rx.match(full)]
    if out:
        return out
    # infer-1.2.0: vendor names stack prefixes (Cloudflare ClientRequestURI,
    # EdgeResponseStatus); strip up to two known prefixes and look again
    s = nk
    for _ in range(2):
        s2 = _VENDOR_PREFIX.sub("", s)
        if s2 == s:
            break
        s = s2
        out = [r for r, rx in _LEX if rx.match(s)]
        if out:
            return out
    return []

# ------------------------------------------------------------ containers

_SYSLOG = re.compile(r"^(?:<(\d{1,3})>)?(?:1 )?"
                     r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})|"
                     r"[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
                     r"(?P<app>[^\s:\[]+)(?:\[(?P<pid>[^\]]*)\])?(?:\s+\S+\s+\S+\s+(?:-|\[.*?\]))?:?\s*(?P<msg>.*)$")
_KV = re.compile(r'([A-Za-z_][\w.\-]*)=("((?:[^"\\]|\\.)*)"|\'([^\']*)\'|[^\s,;]*)')


def _kv_pairs(s: str) -> dict:
    out = {}
    for m in _KV.finditer(s):
        k = m.group(1)
        v = m.group(3) if m.group(3) is not None else (m.group(4) if m.group(4) is not None else m.group(2))
        if k not in out:
            out[k] = v
    return out


def _flatten(d, prefix="", out=None) -> dict:
    out = {} if out is None else out
    if isinstance(d, dict):
        for k in sorted(d):
            _flatten(d[k], f"{prefix}.{k}" if prefix else str(k), out)
    elif isinstance(d, list):
        if all(not isinstance(x, (dict, list)) for x in d):
            out[prefix] = ",".join(str(x) for x in d) if len(d) != 1 else str(d[0])
        else:
            for i, x in enumerate(d[:4]):
                _flatten(x, f"{prefix}.{i}", out)
    elif d is None:
        out[prefix] = ""
    elif isinstance(d, bool):
        out[prefix] = "true" if d else "false"
    else:
        out[prefix] = str(d)
    return out


def sniff(lines: list) -> dict:
    """Container format by majority vote over the sample (deterministic).
    Each line votes for every container it parses as; the container with
    the most votes wins, ties broken by a fixed preference order."""
    votes = Counter()
    fields_dir = next((ln.strip()[len("#Fields:"):].split() for ln in lines[:50]
                       if ln.strip().startswith("#Fields:")), None)
    sample = [ln for ln in lines if ln.strip() and not (fields_dir and ln.lstrip().startswith("#"))][:500]
    for ln in sample:
        s = ln.strip()
        if s.startswith("{"):
            try:
                if isinstance(json.loads(s), dict):
                    votes["json"] += 1
                    continue
            except ValueError:
                pass
        m = _SYSLOG.match(s)
        if m and len(_kv_pairs(m.group("msg"))) >= 1:
            votes["syslog_kv"] += 1
            continue
        if m:
            votes["syslog"] += 1
            continue
        if len(_kv_pairs(s)) >= 3 and len(" ".join(f"{k}={v}" for k, v in _kv_pairs(s).items())) >= 0.6 * len(s):
            votes["kv"] += 1
            continue
        for d, name in ((",", "csv"), ("\t", "tsv"), ("|", "psv"), (" ", "ssv")):
            if s.count(d) >= 3:
                votes[name] += 1
                break
    if not votes:
        return {"container": "unknown", "votes": {}, "header": None, "delimiter": None}
    pref = ["json", "syslog_kv", "kv", "syslog", "csv", "tsv", "psv", "ssv"]
    best = sorted(votes.items(), key=lambda kv: (-kv[1], pref.index(kv[0])))[0][0]
    out = {"container": best, "votes": dict(sorted(votes.items())), "header": None, "delimiter": None}
    if fields_dir and best == "ssv" and all(len(_split(x, " ")) == len(fields_dir) for x in sample[:50]):
        # W3C extended log (IIS, Exchange, proxies): the directive is the header
        return {"container": "ssv", "votes": dict(sorted(votes.items())), "header": fields_dir, "delimiter": " "}
    if best in ("ssv", "psv"):
        delim = " " if best == "ssv" else "|"
        widths = Counter(len(_split(x, delim)) for x in sample)
        if widths.most_common(1)[0][1] < 0.9 * len(sample):
            return {"container": "freetext", "votes": dict(sorted(votes.items())), "header": None,
                    "delimiter": None, "ragged": dict(sorted(widths.items())[:12])}
    if best in ("csv", "tsv", "psv", "ssv"):
        delim = {"csv": ",", "tsv": "\t", "psv": "|", "ssv": " "}[best]
        out["delimiter"] = delim
        first = _split(sample[0], delim)
        second = _split(sample[1], delim) if len(sample) > 1 else []
        # A header row: every cell is a bare identifier and at least one
        # data row below it has a numeric or IP cell in a column where the
        # header has a word. Deterministic, no guessing beyond that.
        is_id = all(re.fullmatch(r"[A-Za-z_][\w.\-]*", c or "_") for c in first)
        # spaced column names (Windows DHCP "IP Address", "Host Name"): words only, no values
        if not is_id and len(first) >= 3:
            is_id = all(re.fullmatch(r"[A-Za-z_][\w.\-]*( [A-Za-z_][\w.\-()]*){0,3}", c or "_")
                        and not value_types(c) & {"int", "ipv4", "iso_ts", "float", "slash_ts", "slash_date",
                                                  "date", "clock"} for c in first)
        data_like = any(value_types(c) & {"int", "ipv4", "iso_ts", "float", "epoch_s", "slash_ts", "slash_date",
                                          "clock"} for c in second)
        if is_id and data_like and len(first) == len(second):
            out["header"] = first
    return out


# ------------------------------------------------------------ free text
# Application logs (Hadoop, OpenStack, Proxifier, Apache error, ...) are
# space-separated with a RAGGED column count: the message is prose with
# typed tokens inside. Those are profiled as "freetext": a leading
# timestamp plus tokens pulled out by a fixed, ordered set of patterns.
# Token field names are chosen to hit the key lexicon (msg.dst ->
# dst_ip, msg.method -> http_method ...), so the SAME role inference and
# the same value-type checks apply; nothing is mapped on a key alone.
_FT_TS = [
    (re.compile(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:[.,]\d+)?"), lambda m: f"{m.group(1)}T{m.group(2)}Z"),
    (re.compile(r"\b(\d{2})(\d{2})(\d{2})[ -](\d{2})(\d{2})(\d{2})\b"),
     lambda m: f"20{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}Z"),
    (re.compile(r"\b(\d{2})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})\b"),
     lambda m: f"20{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}Z"),
    (re.compile(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s(\d{2}:\d{2}:\d{2})\b"), lambda m: f"{m.group(1)} {int(m.group(2))} {m.group(3)}"),
    (re.compile(r"^\[\w{3} (\w{3}) (\d{2}) (\d{2}:\d{2}:\d{2}) (\d{4})\]"),
     lambda m: f"{m.group(4)}-{_MON3[m.group(1)]:02d}-{m.group(2)}T{m.group(3)}Z" if m.group(1) in _MON3 else ""),
    (re.compile(r"^\[?(\d{2})[.-](\d{2})[ -](\d{2}:\d{2}:\d{2})"),
     lambda m: f"{_MONN[int(m.group(1))]} {int(m.group(2))} {m.group(3)}" if 1 <= int(m.group(1)) <= 12 else ""),
]
_MON3 = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
_MONN = [""] + "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_FT_TOK = [
    ("http", re.compile(r'"?\b(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS)\s+(\S+)\s+HTTP/[\d.]+"?')),
    ("status", re.compile(r"\bstatus:?\s*(\d{3})\b")),
    ("bytes", re.compile(r"\b(?:len|bytes|size):?\s*(\d+)\b")),
    ("client", re.compile(r"(?:\bfrom|\bclient|\brhost=|\bsrc=?)\s*\[?(?:client\s)?(\d{1,3}(?:\.\d{1,3}){3})\b")),
    ("client_http", re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\s+\"(?:GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS)\s")),
    ("dst", re.compile(r"\b((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\b")),
    ("exe", re.compile(r"\b([\w.-]+\.exe)\b")),
    ("user", re.compile(r"\bfor (?:invalid user )?([\w.@-]{1,64}) from\b")),
    ("user", re.compile(r"\b(?:invalid user|user=|user) ?\"([A-Za-z0-9_][\w.@-]{0,63})\"")),
    ("user", re.compile(r"\b(?:invalid user|user=|user) ?'([A-Za-z0-9_][\w.@-]{0,63})'")),
    ("user", re.compile(r"\b(?:invalid user|user=|user) ?([A-Za-z0-9_][\w.@-]{0,63})\b")),
    ("result", re.compile(r"\b(Failed|failure|Accepted|Invalid|refused|denied|succeeded|successful)\b")),
]
_RESULT_WORD = {"Failed": "failed", "failure": "failure", "Invalid": "failed", "refused": "rejected",
                "denied": "denied", "Accepted": "accepted", "succeeded": "succeeded", "successful": "success"}
# infer-1.1.2: database / service auth wording (PostgreSQL "connection authorized",
# "password authentication failed"); used only when no other result word matched
_AUTH_RESULT_RX = re.compile(r"\b(authentication failed|login failed|logon failed|authorized|authenticated)\b",
                             re.IGNORECASE)
_NOT_AUTHORIZED = re.compile(r"(?i)(\b(un|non-?)(authori[sz]ed|authenticated)\b|"
                             r"\b(not|cannot|can't|couldn't|never|failed to)\b[\w\s'-]{0,15}?"
                             r"\b(authori[sz]ed|authenticated)\b)")
_AUTH_RESULT = {"authentication failed": "failed", "login failed": "failed", "logon failed": "failed",
                "authorized": "accepted", "authenticated": "accepted"}


def _freetext_record(s: str) -> dict:
    rec = {}
    for rx, fmt in _FT_TS:
        m = rx.search(s[:60])
        if m:
            rec["msg.ts"] = fmt(m)
            break
    for name, rx in _FT_TOK:
        m = rx.search(s)
        if not m:
            continue
        if name == "http":
            rec["msg.method"], rec["msg.url"] = m.group(1), m.group(2)
        elif name == "status":
            rec["msg.status"] = m.group(1)
        elif name == "bytes":
            rec["msg.bytes"] = m.group(1)
        elif name in ("client", "client_http"):
            rec.setdefault("msg.client", m.group(1))
        elif name == "dst":
            rec["msg.dst"], rec["msg.dport"] = m.group(1), m.group(2)
        elif name == "exe":
            rec["msg.process"] = m.group(1)
        elif name == "user":
            if m.group(1) not in ("from", "invalid", "unknown"):
                rec.setdefault("msg.user", m.group(1))
        elif name == "result":
            rec["msg.result"] = _RESULT_WORD[m.group(1)]
    if "msg.result" not in rec:
        m = _AUTH_RESULT_RX.search(s)
        if m:
            # a negated "authorized" / "authenticated" is a failure (review finding)
            rec["msg.result"] = "failed" if _NOT_AUTHORIZED.search(s) else _AUTH_RESULT[m.group(1).lower()]
    if rec.get("msg.ts") == "":
        rec.pop("msg.ts")
    rec["_text"] = s[:400]
    for k, v in _kv_pairs(s).items():
        rec.setdefault("msg." + k, v)
    return rec


def _split(line: str, delim: str) -> list:
    if delim == " ":
        return line.strip().split()
    return next(csv.reader(io.StringIO(line.strip()), delimiter=delim))


def records(lines: list, sn: dict) -> list:
    """Raw lines -> [(line_no, {field: str})]; lines that do not parse in
    the sniffed container are returned with an empty dict (counted as
    unparsed downstream, never guessed)."""
    out = []
    c = sn["container"]
    hdr = sn.get("header")
    for i, ln in enumerate(lines, 1):
        s = ln.strip()
        if not s:
            continue
        rec = {}
        if c == "json":
            try:
                d = json.loads(s)
                rec = _flatten(d) if isinstance(d, dict) else {}
            except ValueError:
                rec = {}
        elif c in ("syslog_kv", "syslog"):
            m = _SYSLOG.match(s)
            if m:
                rec = {"syslog.ts": m.group("ts"), "syslog.host": m.group("host"),
                       "syslog.app": m.group("app")}
                if m.group("pid"):
                    rec["_pid"] = m.group("pid")
                if c == "syslog_kv":
                    rec.update(_kv_pairs(m.group("msg")))
                else:
                    rec.update(_freetext_record(m.group("msg")))
                    rec.pop("msg.ts", None)
        elif c == "kv":
            rec = _kv_pairs(s)
        elif c == "freetext":
            rec = _freetext_record(s)
        elif c in ("csv", "tsv", "psv", "ssv"):
            if hdr and s.startswith("#Fields:"):
                hdr = s[len("#Fields:"):].split()     # W3C: a later directive changes the columns
                continue
            if hdr and s.startswith("#"):
                continue                          # W3C directive (or a commented line under a header)
            cells = _split(s, sn["delimiter"])
            if hdr and cells == hdr:
                continue
            names = hdr if hdr and len(hdr) == len(cells) else [f"col{j}" for j in range(len(cells))]
            if hdr and len(hdr) != len(cells):
                rec = {}
            else:
                rec = dict(zip(names, cells))
        out.append((i, rec))
    return out

# ------------------------------------------------------------ inference


def infer_fields(recs: list) -> dict:
    """Per field: how many records carry it, the share of non-empty values
    of each type, distinct count (capped), and key-lexicon role votes."""
    seen = Counter()
    types = {}
    distinct = {}
    nonempty = Counter()
    roles_ok = {}
    ordered = {}
    for _n, r in recs[:SAMPLE_MAX]:
        for k, v in r.items():
            if k in ("_text", "_pid"):
                continue
            seen[k] += 1
            if v is None or str(v).strip() in ("", "-"):
                continue
            nonempty[k] += 1
            t = types.setdefault(k, Counter())
            vt = value_types(str(v))
            if not vt or (" " in str(v).strip() and not vt & {"command"}):
                vt = vt | {"free"}
            for x in vt:
                t[x] += 1
            rs = roles_ok.setdefault(k, Counter())
            for role, okt in _ROLE_TYPES.items():
                if vt & set(okt):
                    rs[role] += 1
            ds = distinct.setdefault(k, set())
            if len(ds) < 2000:
                ds.add(str(v))
            ov = ordered.setdefault(k, [])
            if len(ov) < 2000:
                ov.append(str(v))
    out = {}
    for k in sorted(seen):
        ne = nonempty[k]
        out[k] = {"present": seen[k], "nonempty": ne,
                  "types": {t: round(c / ne, 4) for t, c in sorted(types.get(k, {}).items())} if ne else {},
                  "role_share": {r: round(c / ne, 4) for r, c in sorted(roles_ok.get(k, {}).items())} if ne else {},
                  "distinct": len(distinct.get(k, ())),
                  # A date column is constant on a one-day sample; it is still the
                  # date (found: a 2000-line FortiGate sample lost time_date).
                  "constant": ne >= 20 and len(distinct.get(k, ())) == 1
                  and max((types.get(k, {}).get(t, 0) / ne for t in _DATE_TYPES), default=0) < ROLE_MIN_SHARE,
                  "key_roles": _key_roles(k),
                  "sample_values": ordered.get(k, [])}
    return out


def _role_share(info: dict, role: str) -> float:
    """Share of non-empty values satisfying ANY of the role's types."""
    return info.get("role_share", {}).get(role, 0.0)


def _role_candidates(fields: dict) -> list:
    """(role, field, score, share, why) for every plausible pairing.
    score = 2 for a key-lexicon vote whose value type agrees, 1 for a
    value-type-only vote on header-less/unnamed data. A key vote whose
    values disagree scores 0 and is reported as needs-review."""
    cands = []
    for f, info in fields.items():
        if not info["nonempty"] or info.get("constant"):
            continue
        roles_here = list(info["key_roles"])
        # A key named like a timestamp whose values are clock times
        # (FortiGate time=HH:MM:SS, W3C time) is the clock half.
        if "time" in roles_here and info["types"].get("clock", 0) >= ROLE_MIN_SHARE:
            roles_here = ["time_clock" if r == "time" else r for r in roles_here]
        if "time_date" in roles_here and max(info["types"].get("date", 0),
                                              info["types"].get("slash_date", 0)) < ROLE_MIN_SHARE:
            roles_here.remove("time_date")
        for role in roles_here:
            sh = _role_share(info, role)
            # Disambiguate the overloaded keys by value type.
            if role == "status_code" and info["types"].get("http_status", 0) < ROLE_MIN_SHARE:
                continue
            if role == "outcome" and info["types"].get("http_status", 0) >= ROLE_MIN_SHARE \
                    and info["types"].get("outcome", 0) < ROLE_MIN_SHARE:
                continue
            if role == "api_operation" and info["types"].get("http_method", 0) >= ROLE_MIN_SHARE:
                continue
            if role in ("user", "host", "resource", "api_operation", "process") and \
                    info["types"].get("ipv4", 0) >= ROLE_MIN_SHARE:
                continue
            if role == "user" and info["types"].get("command", 0) >= 0.5:
                continue
            if role in ("bytes_out", "bytes_in", "packets", "src_port", "dst_port") and \
                    (info["types"].get("epoch_s", 0) >= ROLE_MIN_SHARE):
                continue
            cands.append((role, f, 2 if sh >= ROLE_MIN_SHARE else 0, sh, "key"))
        if not info["key_roles"] or re.fullmatch(r"col\d+", f):
            for t, role in _TYPE_ONLY.items():
                sh = info["types"].get(t, 0.0)
                if sh >= ROLE_MIN_SHARE:
                    cands.append((role, f, 1, sh, "type"))
    return cands


def _positional(fields: dict, assigned: dict, used: set) -> dict:
    """Header-less delimited data: name IP / port / count columns by type
    and position. Two IPv4 columns -> first is src, second dst (the order
    in every public flow format we know: NetFlow, IPFIX text exports,
    VPC Flow Logs, Zeek conn). Ports: the two port-range integer columns
    immediately after the IP pair. Counts after that: packets then bytes
    when two monotone-related count columns exist. Reported as
    'positional' so a reviewer sees exactly which roles came from order."""
    why = {}
    cols = [f for f in sorted(fields, key=lambda x: int(x[3:]) if re.fullmatch(r"col\d+", x) else 10**6)
            if re.fullmatch(r"col\d+", f) and f not in used]
    def share(f, t):
        return fields[f]["types"].get(t, 0.0)
    ips = [f for f in cols if share(f, "ipv4") >= ROLE_MIN_SHARE]
    if len(ips) >= 2 and "src_ip" not in assigned and "dst_ip" not in assigned:
        assigned["src_ip"], assigned["dst_ip"] = ips[0], ips[1]
        used |= {ips[0], ips[1]}
        why["src_ip"] = why["dst_ip"] = "positional: first two IPv4 columns"
        after = [f for f in cols if f not in used and int(f[3:]) > int(ips[1][3:])]
        ports = [f for f in after[:2] if share(f, "port_range") >= ROLE_MIN_SHARE
                 and share(f, "epoch_s") < 0.5]
        if len(ports) == 2:
            assigned["src_port"], assigned["dst_port"] = ports
            used |= set(ports)
            why["src_port"] = why["dst_port"] = "positional: two port-range columns after the IP pair"
            rest = [f for f in after[2:] if f not in used]
            if rest and share(rest[0], "int") >= ROLE_MIN_SHARE and fields[rest[0]]["distinct"] <= 256:
                assigned["proto"] = rest[0]
                used.add(rest[0])
                why["proto"] = "positional: small-cardinality int after the ports (IANA protocol number)"
                rest = rest[1:]
            cnt = [f for f in rest if share(f, "count") >= ROLE_MIN_SHARE and share(f, "epoch_s") < 0.5]
            if len(cnt) >= 2:
                assigned["packets"], assigned["bytes_out"] = cnt[0], cnt[1]
                used |= {cnt[0], cnt[1]}
                why["packets"] = why["bytes_out"] = "positional: two count columns after proto (packets, bytes)"
    if "outcome" not in assigned:
        for f in cols:
            if f not in used and share(f, "outcome") >= ROLE_MIN_SHARE:
                assigned["outcome"] = f
                used.add(f)
                why["outcome"] = "type: outcome words"
                break
    if "time" not in assigned:
        for f in cols:
            if f not in used and share(f, "epoch_s") >= ROLE_MIN_SHARE:
                assigned["time"] = f
                used.add(f)
                why["time"] = "type: first epoch-seconds column"
                break
    return why

# OCSF class from the roles present. A record may support more than one
# class (a firewall kv line with user and outcome is Network Activity; an
# auth record is Authentication only when an auth-ish outcome exists).
_CLASS_RULES = [
    (4002, ("url",), "HTTP Activity"),
    (4003, ("query",), "DNS Activity"),
    (1007, ("cmd_line",), "Process Activity"),
    (6003, ("api_operation", "user"), "API Activity"),
    (4001, ("src_ip", "dst_ip"), "Network Activity"),
    (4001, ("dst_ip", "dst_port"), "Network Activity (destination only: client-side proxy / connection log)"),
    (3002, ("user", "outcome"), "Authentication"),
]


def propose_mapping(fields: dict, source_name: str, container: dict, date_order: str | None = None) -> dict:
    cands = _role_candidates(fields)
    assigned, why, review = {}, {}, []
    used = set()
    # Strongest evidence first; ties: role priority, then field name.
    prio = list(_ROLE_TYPES)
    for role, f, score, sh, how in sorted(cands, key=lambda c: (-c[2], -c[3], prio.index(c[0]), c[1])):
        if score == 0:
            review.append({"role": role, "field": f, "share": sh,
                           "why": "key name suggests the role but values disagree"})
            continue
        if role in assigned or f in used:
            continue
        assigned[role] = f
        used.add(f)
        why[role] = f"{how}: {sh:.3f} of values are {'/'.join(_ROLE_TYPES[role])}"
    why.update(_positional(fields, assigned, used))
    # v14 P-CRAWLFIX F3 (PREREG-v14-ADDENDUM-14): "remote" is relative to
    # the logger. A web SERVER log's remote_ip is the client; a CLIENT
    # fetch log (absolute URLs: crawler, proxy client, HTTP library) logs
    # the server it fetched as remote_ip, so there it is the destination.
    if ("src_ip" in assigned and "dst_ip" not in assigned and "url" in assigned
            and fields[assigned["url"]]["types"].get("url", 0) >= ROLE_MIN_SHARE
            and re.fullmatch(r"remote(ip|addr|address)|serverip|remoteipaddress",
                             _norm_key(assigned["src_ip"]))):
        assigned["dst_ip"] = assigned.pop("src_ip")
        why["dst_ip"] = ("key: remote address in a client-side fetch log (absolute URLs) is the "
                         "server fetched")
        why.pop("src_ip", None)
    # A 'time' split into date + clock columns (FortiGate kv, W3C logs).
    if "time" not in assigned and "time_date" in assigned:
        why["time"] = "composed: time_date + time_clock"
    for r in ("time_date", "time_clock"):
        if r in assigned and "time" in assigned and assigned["time"] != assigned[r]:
            used.discard(assigned.pop(r))
            why.pop(r, None)
    # An auth outcome needs auth evidence: either the source says it (an
    # api_operation / message naming a login) or the record has no
    # network 5-tuple (a pure auth trail). Network Activity's allow/deny
    # is NOT an authentication outcome.
    classes = []
    url_is_web = "url" in assigned and ("http_method" in assigned or "status_code" in assigned
                                        or fields[assigned["url"]]["types"].get("url", 0) >= ROLE_MIN_SHARE)
    if "url" in assigned and not url_is_web:
        review.append({"role": "url", "field": assigned["url"], "share": 0.0,
                       "why": "path-like values with no HTTP method, status or scheme: not claimed as HTTP"})
    for cls, need, name in _CLASS_RULES:
        if any(c["class_uid"] == cls for c in classes):
            continue
        if cls == 4002 and not url_is_web:
            continue
        if all(r in assigned for r in need):
            classes.append({"class_uid": cls, "name": name, "roles": list(need)})
    auth_why = _auth_source_evidence(fields)
    if auth_why and "user" in assigned and not any(c["class_uid"] == 3002 for c in classes):
        classes.append({"class_uid": 3002, "name": "Authentication (the source says so: " + auth_why + ")",
                        "roles": ["user"]})
    unmapped = sorted(f for f in fields if f not in used and not fields[f].get("constant"))
    constants = sorted(f for f in fields if fields[f].get("constant"))
    body = {"version": INFER_VERSION, "source": source_name,
            "container": {k: container[k] for k in ("container", "delimiter", "header")},
            "roles": dict(sorted(assigned.items())), "why": dict(sorted(why.items())),
            "classes": classes, "unmapped_fields": unmapped, "constant_fields": constants,
            "needs_review": sorted(review, key=lambda x: (x["role"], x["field"]))}
    if auth_why and "user" in assigned:
        body["auth_source"] = auth_why
    tf = assigned.get("time") or assigned.get("time_date")
    if tf and max(fields[tf]["types"].get("slash_ts", 0), fields[tf]["types"].get("slash_date", 0)) >= ROLE_MIN_SHARE:
        order, ambiguous = ((date_order, False) if date_order in ("mdy", "dmy")
                            else _date_order(fields[tf].get("sample_values", ())))
        body["date_order"] = order
        if ambiguous:
            body["needs_review"] = sorted(body["needs_review"] + [{
                "role": "time", "field": tf, "share": 0.0,
                "why": "slash dates with day and month both <= 12 in the sample: order assumed month first; "
                       "confirm before approving"}], key=lambda x: (x["role"], x["field"]))
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
    body["sha256"] = hashlib.sha256(canon.encode()).hexdigest()
    body["status"] = "PROPOSED"
    return body


_AUTH_TOKENS = frozenset(("signin", "signon", "login", "logon", "authn", "authentication", "auth", "mfa",
                          "factor", "sso", "signins", "logins", "logons"))


def _name_tokens(name: str) -> set:
    """Tokens of a field name (camelCase, snake, dotted), plus adjacent pairs
    joined ("sign"+"In" -> "signin"); substrings never count (processor is
    not sso, catalog_index is not login)."""
    toks = [x.lower() for x in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", name)]
    return set(toks) | {a + b for a, b in zip(toks, toks[1:])}


def _auth_source_evidence(fields: dict) -> str:
    """Why this source is an authentication trail, or "" when it is not
    shown to be: a field NAME in the auth vocabulary, or a field (constant
    ones included) whose sampled values are mostly sign-in / auth words.
    A firewall or proxy log with a user column has neither."""
    for f in sorted(fields):
        if _name_tokens(f) & _AUTH_TOKENS:
            return f"field {f}"
    for f in sorted(fields):
        types = fields[f].get("types") or {}
        if max((types.get(x, 0) for x in ("fqdn", "url", "email", "ipv4", "path")), default=0) >= 0.2:
            continue          # a host or URL that contains "login" is not an auth trail
        vals = fields[f].get("sample_values") or ()
        if vals and sum(1 for v in vals if _AUTH_OP.search(str(v))) >= 0.5 * len(vals):
            return f"values of {f}"
    return ""


def _date_order(values) -> tuple:
    """('dmy' | 'mdy', ambiguous?) for slash dates, values in FILE order.
    1. A first part > 12 can only be a day (dmy); a second part > 12 only
       a day (mdy).
    2. Otherwise logs are (near) chronological: the order under which
       consecutive timestamps are closer together wins, when it is at
       least twice as tight as the other.
    3. Otherwise ambiguous: 'mdy' (US-default vendors), flagged for review."""
    first = second = 0
    for v in values:
        m = re.match(r"^(\d{1,2})/(\d{1,2})/", str(v).strip())
        if m:
            first, second = max(first, int(m.group(1))), max(second, int(m.group(2)))
    if first > 12 and second <= 12:
        return "dmy", False
    if second > 12 and first <= 12:
        return "mdy", False
    gaps = {}
    for order in ("mdy", "dmy"):
        ts = [x[2] for x in (_ts(v if ":" in str(v) else f"{v} 00:00:00", 2026, order) for v in values) if x]
        gaps[order] = sum(abs(b - a) for a, b in zip(ts, ts[1:])) if len(ts) >= 2 else None
    g1, g2 = gaps["mdy"], gaps["dmy"]
    if g1 is not None and g2 is not None:
        if g2 * 2 <= g1:
            return "dmy", False
        if g1 * 2 <= g2:
            return "mdy", False
    return "mdy", True


def mapping_hash(mapping: dict) -> str:
    body = {k: v for k, v in mapping.items() if k not in ("sha256", "status")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

# ------------------------------------------------------------ apply

_MON = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
_AUTH_OP = re.compile(r"(?i)(log ?in|log ?on|sign.?in|auth|session\.start|sso|mfa|password|invalid user|pam_unix)")
_FAIL = re.compile(r"(?i)^(deny|denied|drop(ped)?|reject(ed)?|block(ed)?|fail(ed|ure)?|error)$")
_OK = re.compile(r"(?i)^(accept(ed)?|allow(ed)?|permit(ted)?|success(ful)?|succeeded|ok|pass(ed)?|true)$")


def _ts(v: str, year: int, order: str = "mdy"):
    """-> (YYYY-MM-DD, hour, epoch seconds float) or None. UTC. order is
    the day / month order of slash dates ('mdy' or 'dmy')."""
    s = str(v).strip()
    m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4}|\d{2})[ T:](\d{1,2}):(\d{2})(?::(\d{2}))?(\.\d+)?$", s)
    if m:
        a, b, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        y = y + 2000 if y < 100 else y
        mo, d = (b, a) if order == "dmy" else (a, b)
        try:
            dt = datetime(y, mo, d, int(m.group(4)), int(m.group(5)), int(m.group(6) or 0), tzinfo=timezone.utc)
        except ValueError:
            return None
        return dt.strftime("%Y-%m-%d"), dt.hour, dt.timestamp() + float(m.group(7) or 0)
    if re.fullmatch(r"\d{12,13}", s):
        dt = datetime.fromtimestamp(int(s) / 1000, tz=timezone.utc)
    elif re.fullmatch(r"\d{9,10}(\.\d+)?", s):
        dt = datetime.fromtimestamp(float(s), tz=timezone.utc)
    else:
        m = re.match(r"^(\d{4})[-/](\d{2})[-/](\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$", s)
        if m:
            y, mo, d, h, mi, se = (int(m.group(i)) for i in range(1, 7))
            frac = float(m.group(7) or 0)
            dt = datetime(y, mo, d, h, mi, se, tzinfo=timezone.utc)
            tz = m.group(8)
            if tz and tz != "Z":
                sign = 1 if tz[0] == "+" else -1
                hh, mm = int(tz[1:3]), int(tz[-2:])
                from datetime import timedelta
                dt = dt - sign * timedelta(hours=hh, minutes=mm)
            return dt.strftime("%Y-%m-%d"), dt.hour, dt.timestamp() + frac
        m = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s(\d{2}):(\d{2}):(\d{2})$", s)
        if m and m.group(1) in _MON:
            dt = datetime(year, _MON[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)),
                          int(m.group(5)), tzinfo=timezone.utc)
        else:
            return None
    return dt.strftime("%Y-%m-%d"), dt.hour, dt.timestamp()


def _mapping_shape_ok(m) -> bool:
    c = m.get("container") if isinstance(m, dict) else None
    return (isinstance(m, dict) and isinstance(c, dict) and isinstance(c.get("container"), str)
            and isinstance(m.get("roles"), dict)
            and all(isinstance(k, str) and isinstance(v, str) for k, v in m["roles"].items())
            and isinstance(m.get("classes"), list)
            and all(isinstance(x, dict) and isinstance(x.get("class_uid"), int) for x in m["classes"])
            and isinstance(m.get("source", ""), str)
            and (c.get("header") is None or isinstance(c.get("header"), list)))


def apply_mapping(lines: list, mapping: dict, approval: str, year: int = 2026) -> dict:
    """Approved mapping + raw lines -> OCSF events (ocsf._ev shape) and
    parse accounting. Refuses (returns no events, status REFUSED) when the
    approval token is not the mapping's own sha256, or the mapping was
    edited after approval (hash mismatch), or is not shaped like a mapping
    scan() produced (v1.0 review finding: a malformed mapping crashed)."""
    if not _mapping_shape_ok(mapping):
        return {"status": "REFUSED", "why": "not a mapping produced by infer.scan (missing or malformed fields)",
                "events": [], "lines": 0, "unparsed_lines": [], "formats": {}}
    h = mapping_hash(mapping)
    if approval != h or mapping.get("sha256") != h:
        return {"status": "REFUSED", "why": "approval token does not match the mapping sha256",
                "events": [], "lines": 0, "unparsed_lines": [], "formats": {}}
    from .ocsf import _ev
    c = mapping["container"]
    sn = {"container": c["container"], "delimiter": c["delimiter"], "header": c["header"]}
    R = mapping["roles"]
    cls_ids = [x["class_uid"] for x in mapping["classes"]]
    fmt = "inferred:" + mapping["source"]
    events, unparsed, n_lines = [], [], 0
    last_auth = {}   # attempt dedupe, see below
    order = mapping.get("date_order", "mdy")
    auth_src = bool(mapping.get("auth_source"))
    for n, rec in records(lines, sn):
        n_lines += 1
        if not rec:
            unparsed.append(n)
            continue
        g = lambda role: str(rec.get(R[role], "")).strip() if role in R else ""
        t = None
        if "time" in R:
            t = _ts(g("time"), year, order)
        elif "time_date" in R:
            t = _ts(g("time_date") + " " + (g("time_clock") or "00:00:00"), year, order)
        if t is None and "syslog.ts" in rec:
            t = _ts(rec["syslog.ts"], year)
        if t is None:
            unparsed.append(n)
            continue
        day, hour, epoch = t
        user = g("user")
        if user in ("-", "none", "null"):
            user = ""
        base = {"hour": hour, "epoch": epoch}
        host = g("host") or rec.get("syslog.host", "")
        if host:
            base["host"] = host
        for r in ("src_ip", "dst_ip"):
            if g(r) and g(r) != "-":
                base[r] = g(r)
        for r in ("src_port", "dst_port", "bytes_out", "bytes_in", "packets"):
            if re.fullmatch(r"\d+", g(r)):
                base[r] = int(g(r))
        # REAL-NET-3 O1: bytes back derived from the flow total when not given
        if "bytes_in" not in base and "bytes_out" in base and re.fullmatch(r"\d+", g("bytes_total")):
            base["bytes_in"] = max(0, int(g("bytes_total")) - base["bytes_out"])
        cref = g("change_ref")
        if cref and cref not in ("-", "none", "null", "n/a"):
            base["change_ref"] = cref
        if g("proto"):
            base["proto"] = g("proto").lower()
        out_word = g("outcome")
        fail = bool(_FAIL.match(out_word)) if out_word else False
        if out_word:
            base["outcome"] = out_word.lower()
        evs = []
        for cid in cls_ids:
            if cid == 4002 and g("url"):
                url = g("url")
                path = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*", "", url) or "/"
                dhost = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/:]+)", url)
                kw = dict(base, http_method=g("http_method") or "GET", url=url, url_path=path,
                          status_code=int(g("status_code")) if re.fullmatch(r"\d{3}", g("status_code")) else 0,
                          user_agent=g("user_agent"))
                kw["direction"] = "outbound" if dhost else "inbound"
                if dhost:
                    kw["dst_host"] = dhost.group(1)
                kw.setdefault("bytes_out", base.get("bytes_out", 0))
                evs.append(_ev(4002, fmt, n, user, day, **kw))
            elif cid == 4003 and g("query"):
                evs.append(_ev(4003, fmt, n, user, day, query=g("query"), **base))
            elif cid == 1007 and g("cmd_line"):
                cmd = g("cmd_line")
                evs.append(_ev(1007, fmt, n, user, day, process=g("process") or cmd.split()[0],
                               cmd_line=cmd, **base))
            elif cid == 6003 and g("api_operation"):
                op = g("api_operation")
                kw = dict(base, api_operation=op, resource=g("resource"),
                          status="failure" if fail else "success")
                evs.append(_ev(6003, fmt, n, user, day, **kw))
                if _AUTH_OP.search(op):
                    evs.append(_ev(3002, fmt, n, user, day, status="failure" if fail else "success",
                                   **{k: v for k, v in base.items() if k != "outcome"}))
            elif cid == 4001 and g("dst_ip") and (g("src_ip") or g("dst_port")):
                evs.append(_ev(4001, fmt, n, user, day, **dict(base, blocked=fail)))
            elif cid == 3002 and user and (out_word or auth_src) and (
                    auth_src or "api_operation" not in R and "src_ip" not in R or _AUTH_OP.search(
                        g("api_operation") + " " + rec.get("syslog.app", "")
                        + " " + rec.get("_text", ""))):
                st = ("failure" if fail else "success") if out_word and (fail or _OK.match(out_word)) \
                    else ("failure" if fail else "success") if out_word and not auth_src else "unknown"
                evs.append(_ev(3002, fmt, n, user, day, status=st,
                               **{k: v for k, v in base.items() if k != "outcome"}))
        # One authentication ATTEMPT often writes 2-3 lines (sshd: "Invalid
        # user x from ip" then "Failed password for invalid user x from ip",
        # plus a pam_unix line). Measured on the public loghub OpenSSH_2k
        # log: without this the inferred path counted 1,011 failures where
        # the hand-written parser counts 523, and the spray verdict on one
        # source flipped. Collapse 3002 events with the same (host, pid,
        # user, src, status) within 2 s: generic, needs no product rule.
        kept = []
        for e in evs:
            if e["class_uid"] == 3002:
                k = (e.get("host", ""), rec.get("_pid", ""), e["user"], e.get("src_ip", ""), e.get("status"))
                if k in last_auth and abs(e["epoch"] - last_auth[k]) <= 2.0:
                    last_auth[k] = e["epoch"]
                    continue
                last_auth[k] = e["epoch"]
            kept.append(e)
        evs = kept
        if not evs:
            unparsed.append(n)
        events += evs
    events.sort(key=lambda e: (e["line"], e["class_uid"]))
    return {"status": "APPLIED", "events": events, "lines": n_lines,
            "unparsed_lines": sorted(unparsed), "formats": {fmt: n_lines - len(unparsed)}}

# ------------------------------------------------------------ one call


def _columns_reading(lines: list, sn: dict, mapping: dict):
    """v14 P-CRAWLFIX F1 (PREREG-v14-ADDENDUM-14): a line that starts with
    a timestamp and continues with space separated columns also matches
    the syslog header (Heritrix crawl.log, Squid, many app logs). When the
    syslog reading maps no role beyond time and >= 90% of lines split on
    runs of spaces into the same number (>= 8) of columns, re-read the
    sample as whitespace columns. Returns (container, records, fields,
    mapping) or None."""
    if sn.get("container") != "syslog" or set(mapping["roles"]) - {"time"}:
        return None
    sample = [ln for ln in lines if ln.strip()][:500]
    widths = Counter(len(ln.split()) for ln in sample)
    width, n = widths.most_common(1)[0]
    if width < 8 or n < 0.9 * len(sample):
        return None
    sn2 = {"container": "ssv", "votes": dict(sn.get("votes", {})), "header": None, "delimiter": " ",
           "reread_from": "syslog"}
    recs = records(lines, sn2)
    return sn2, recs, infer_fields(recs), mapping


_ENTITY_ROLES = ("user", "host", "src_ip")
_NOT_ENTITY = re.compile(r"^(-?\d{1,4}|[A-Z]+|[a-z]+/[\w.+-]+|-)$")


def _column_entity(fields: dict, mapping: dict, source_name: str, sn: dict, recs: list = ()) -> dict:
    """F1, second half: in a column reading with no entity role, the first
    low-cardinality token column (<= 256 distinct values; not a status,
    method or MIME type) is the host role (a worker / thread / node id)."""
    if any(r in mapping["roles"] for r in _ENTITY_ROLES):
        return mapping
    used = set(mapping["roles"].values())
    for f in sorted(fields, key=lambda x: int(x[3:]) if re.fullmatch(r"col\d+", x) else 10**6):
        info = fields[f]
        if f in used or info.get("constant") or not info["nonempty"] or info["distinct"] > 256:
            continue
        sample = [r[f] for _n, r in list(recs)[:SAMPLE_MAX] if r.get(f) not in (None, "")]
        if any(info["types"].get(tp, 0) >= 0.5 for tp in ("http_status", "http_method", "int", "count",
                                                          "url", "path", "iso_ts", "ipv4")):
            continue
        if sample and sum(1 for v in sample if _NOT_ENTITY.match(str(v))) >= 0.5 * len(sample):
            continue
        roles = dict(mapping["roles"], host=f)
        body = {k: v for k, v in mapping.items() if k not in ("sha256", "status")}
        body["roles"] = dict(sorted(roles.items()))
        body["why"] = dict(sorted(dict(mapping["why"], host=(
            "column reading: first low-cardinality token column (worker / thread / node id)")).items()))
        body["unmapped_fields"] = [x for x in mapping["unmapped_fields"] if x != f]
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
        body["sha256"] = hashlib.sha256(canon.encode()).hexdigest()
        body["status"] = "PROPOSED"
        return body
    return mapping


def scan(text: str, source_name: str, date_order: str | None = None) -> dict:
    """The onboarding scan for an unknown source sample: container, field
    profile, proposed mapping (PROPOSED, needs a human approval of its
    sha256). Nothing is applied here. date_order ('mdy' / 'dmy') is the
    operator's answer for slash dates the data cannot decide."""
    lines = text.splitlines()
    sn = sniff(lines)
    recs = records(lines, sn)
    fields = infer_fields(recs)
    mapping = propose_mapping(fields, source_name, sn, date_order)
    cols = _columns_reading(lines, sn, mapping)
    if cols is not None:
        sn, recs, fields, mapping = cols
        mapping = propose_mapping(fields, source_name, sn, date_order)
        mapping = _column_entity(fields, mapping, source_name, sn, recs)
    # the per-field value sample is internal (date order only): raw values
    # never leave the scan
    fields = {k: {x: y for x, y in v.items() if x != "sample_values"} for k, v in fields.items()}
    return {"container": sn, "records": len(recs),
            "parsed_records": sum(1 for _n, r in recs if r),
            "fields": fields, "mapping": mapping}

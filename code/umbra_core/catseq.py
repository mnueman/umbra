"""v10 (Claude, Day 4 3 PM continuation): the semantic category sequence
from raw events, the last DayRecord input that only the generator could
produce (round trip NOT_ROUNDTRIPPED: "categories order").

What it does.
  1. line_epoch(line): the event time of one raw line, in UTC seconds,
     from the timestamp forms the 14 bundled formats carry (auditd
     msg=audit(epoch:serial), ISO-8601 fields, epoch "ts" / "rt" ms,
     NCSA [dd/Mon/yyyy:hh:mm:ss], syslog "Mon dd hh:mm:ss"). None when the
     line carries no time; such events keep their line order.
  2. category_of(event): the generator's 13-symbol alphabet
     (generate.CATEGORIES) from the OCSF class and fields. Cred-dump and
     discovery come from the SAME rule tables the scored rules use
     (exec_cred.CRED_RULES, a discovery verb set), never from labels.
  3. sequences(events, lines): per user|day the ordered categories, by
     (time, line). collapse=True merges consecutive repeats (a run of 600
     process starts becomes one "exec"), which is the open question for
     re-baselining: the generator sequence is a short Markov walk (median
     17), a real day is hundreds of events (median 613 in the raw
     rendering of the scored world).

What it does NOT do. It is not wired into scoring. The seq detectors were
fitted on generator sequences; feeding them raw sequences without
re-baselining would change scores for reasons unrelated to detection.
tools/diag/catseq_len.py measures the length gap; re-baselining is the
next step and is pre-registered there before any scoring use.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from .ocsf import _LSASS, lsass_read

_MON = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
_T_AUDIT = re.compile(r"msg=audit\((\d+)\.\d+:\d+\)")
_T_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")
_T_CLF = re.compile(r"\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})")
_T_EPOCH = re.compile(r'"ts"\s*:\s*(\d{9,10})(?:\.\d+)?')
_T_RT = re.compile(r"\brt=(\d{12,13})\b")
_T_SYSLOG = re.compile(r"^(?:<\d+>)?(?:\d+:\s*)?\*?(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")


def _utc(y, mo, d, h, mi, s) -> int:
    return int(datetime(int(y), int(mo), int(d), int(h), int(mi), int(s),
                        tzinfo=timezone.utc).timestamp())


def line_epoch(line: str, year: int = 2026):
    """UTC seconds of a raw line, or None. Order of tries is fixed."""
    m = _T_AUDIT.search(line)
    if m:
        return int(m.group(1))
    m = _T_EPOCH.search(line)
    if m:
        return int(m.group(1))
    m = _T_RT.search(line)
    if m:
        return int(m.group(1)) // 1000
    m = _T_ISO.search(line)
    if m:
        return _utc(*m.groups())
    m = _T_CLF.search(line)
    if m and m.group(2) in _MON:
        d, mo, y, h, mi, s = m.groups()
        return _utc(y, _MON[mo], d, h, mi, s)
    m = _T_SYSLOG.search(line)
    if m and m.group(1) in _MON:
        mo, d, h, mi, s = m.groups()
        return _utc(year, _MON[mo], d, h, mi, s)
    return None


_DISCOVERY = re.compile(
    r"(?i)(^|[\\/\s])(whoami|ipconfig|systeminfo|nltest|hostname|ifconfig|uname|"
    r"arp|route|netstat|tasklist|quser)(\.exe)?(\s|$)|\bnet(\.exe)?\s+(user|group|view|localgroup)\b"
    r"|\bid(\s|$)")
_PS = re.compile(r"(?i)^(pwsh|powershell)")


def _cred_cmd(cmd: str) -> bool:
    from .exec_cred import CRED_RULES, match_subs
    return bool(cmd) and bool(match_subs(CRED_RULES, cmd))


def category_of(e: dict):
    """One OCSF event -> one generate.CATEGORIES symbol, or None for a
    class the alphabet has no symbol for (file update, DNS, HTTP in)."""
    c = e["class_uid"]
    if c == 3002:
        if e.get("status") == "failure":
            return "logon_fail"
        if str(e.get("logon_type", "")) in ("3", "10"):
            return "lateral"
        return "logon"
    if c == 1007:
        if e.get("activity") == "open":
            return ("cred_access" if e.get("target_process") == _LSASS
                    and lsass_read(e.get("granted_access", "")) else None)
        from .ocsf import canonical_cmd
        cmd = canonical_cmd(e.get("cmd_line", "") or "")
        if _cred_cmd(cmd):
            return "cred_access"
        if _DISCOVERY.search(cmd):
            return "discovery"
        if e.get("elevated"):
            return "privesc"
        if _PS.match(e.get("process", "") or ""):
            return "ps"
        return "exec"
    if c == 6003:
        return "cloud_api"
    if c == 1001:
        return "file_read" if e.get("activity") == "read" else None
    if c == 1006:
        return "persist"
    if c == 1008:
        return "log_clear"
    if c == 4001:
        return "egress"
    if c == 4002:
        return "egress" if e.get("direction") == "outbound" else None
    return None


def sequences(events: list, line_times: dict, collapse: bool = False) -> dict:
    """Per "user|day": ordered categories. Order is (event time, line);
    an event whose line has no time sorts at its line among the rest of
    that entity-day's untimed events, after all timed ones."""
    rows = {}
    guid_user = {e["proc_guid"]: e["user"] for e in events if e.get("proc_guid") and e["user"]}
    for e in events:
        if not e["user"] and e.get("src_guid") in guid_user:
            e = dict(e, user=guid_user[e["src_guid"]])
        cat = category_of(e)
        if cat is None:
            continue
        key = f"{e['user'] or (('host:' + e['host']) if e.get('host') else '') or e.get('src_ip', '') or '?'}|{e['day']}"
        t = line_times.get(e["line"])
        rows.setdefault(key, []).append((t is None, t or 0, e["line"], cat))
    out = {}
    for key in sorted(rows):
        seq = [c for *_k, c in sorted(rows[key])]
        if collapse:
            seq = [c for i, c in enumerate(seq) if i == 0 or c != seq[i - 1]]
        out[key] = seq
    return out


def from_text(text: str, year: int = 2026, collapse: bool = False) -> dict:
    """Raw text -> per entity-day category sequences (normalise + times)."""
    from .ocsf import normalise
    norm = normalise(text, year)
    times = {i + 1: line_epoch(ln, year) for i, ln in enumerate(text.splitlines())}
    return sequences(norm["events"], times, collapse)

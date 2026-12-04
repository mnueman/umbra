"""Event validation at the API boundary (v1.0 bulletproofing).

Events reach the engines from parsers (always well formed) but also from
integrations that map fields by hand. One malformed event must never crash
a run over billions. sanitize_events() is applied once, at the front door:

- an event without a valid class_uid (int) or day (YYYY-MM-DD) cannot be
  placed: it is DROPPED and counted;
- missing user / line get safe defaults ("" / its position);
- numeric fields that are not numbers are REMOVED (never guessed);
- non-string text fields become strings; very long text is truncated.

A well-formed event is returned unchanged (same keys, same values), so
results on valid input cannot move. The report is written into the run
manifest notes: nothing is repaired silently.
"""
from __future__ import annotations

import re

SANITIZE_VERSION = "sanitize-1.0.0"
_DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_INT_FIELDS = ("src_port", "dst_port", "bytes_out", "bytes_in", "packets", "line", "status_code")
_NUM_FIELDS = ("epoch", "hour")
_TEXT_FIELDS = ("user", "host", "process", "cmd_line", "src_ip", "dst_ip", "dst_host", "url", "query",
                "api_operation", "job_name", "file_name", "target_process", "user_agent", "status",
                "activity", "logon_type", "auth_type", "src_host")
MAX_TEXT = 100_000


def _num(v, as_int: bool):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return int(v) if as_int else v
    try:
        f = float(str(v).strip())
    except (TypeError, ValueError):
        return None
    if f != f or f in (float("inf"), float("-inf")):
        return None
    return int(f) if as_int else f


def sanitize_events(events) -> tuple:
    """-> (clean events, report dict). Order preserved."""
    out = []
    rep = {"input": 0, "dropped_no_class": 0, "dropped_bad_day": 0, "repaired": 0, "not_a_dict": 0}
    for i, e in enumerate(events or ()):
        rep["input"] += 1
        if not isinstance(e, dict):
            rep["not_a_dict"] += 1
            continue
        cu = e.get("class_uid")
        if isinstance(cu, bool) or not isinstance(cu, int):
            n = _num(cu, True)
            if n is None:
                rep["dropped_no_class"] += 1
                continue
            cu = n
        day = e.get("day")
        if not isinstance(day, str) or not _DAY.match(day):
            rep["dropped_bad_day"] += 1
            continue
        fixed = None

        def put(k, v):
            nonlocal fixed
            if fixed is None:
                fixed = dict(e)
            if v is None:
                fixed.pop(k, None)
            else:
                fixed[k] = v
        if cu != e.get("class_uid"):
            put("class_uid", cu)
        if not isinstance(e.get("user"), str):
            put("user", "" if e.get("user") is None else str(e.get("user"))[:MAX_TEXT])
        if "line" not in e or isinstance(e.get("line"), bool) or not isinstance(e.get("line"), int):
            n = _num(e.get("line"), True)
            put("line", i + 1 if n is None else n)
        for k in _INT_FIELDS:
            if k in e and k != "line" and (isinstance(e[k], bool) or not isinstance(e[k], int) or e[k] < 0):
                n = _num(e[k], True)
                put(k, n if n is not None and n >= 0 else None)
        for k in _NUM_FIELDS:
            if k in e and (isinstance(e[k], bool) or not isinstance(e[k], (int, float))):
                put(k, _num(e[k], False))
        for k in _TEXT_FIELDS:
            if k in e and e[k] is not None and k != "user":
                v = e[k]
                if not isinstance(v, str):
                    put(k, str(v)[:MAX_TEXT])
                elif len(v) > MAX_TEXT:
                    put(k, v[:MAX_TEXT])
            elif k in e and e[k] is None and k != "user":
                put(k, None)
        if fixed is not None:
            rep["repaired"] += 1
            out.append(fixed)
        else:
            out.append(e)
    rep["output"] = len(out)
    return out, rep

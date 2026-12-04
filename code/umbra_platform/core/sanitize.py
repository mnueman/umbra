"""Validation of the platform packs' structured inputs (v1.0 bulletproofing).

Commits for the code pack, daily rows for the reliability and network
packs. A malformed item never crashes a run: items that cannot be placed
(no key, no valid time or day) are dropped; numeric fields that are not
finite numbers (or are negative where that is meaningless) become ABSENT,
which the packs already treat as "this source does not carry it" (no
detector runs on it). Valid input is returned unchanged.
"""
from __future__ import annotations

import math
from datetime import datetime

PLATFORM_SANITIZE_VERSION = "platform-sanitize-1.0.0"
_STATUSES = ("added", "modified", "deleted", "renamed")
MAX_ABS = 1e15   # larger magnitudes are not measurements


def _finite(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        try:
            v = float(str(v).strip())
        except (TypeError, ValueError):
            return None
    return v if math.isfinite(v) and abs(v) <= MAX_ABS else None


def _iso_ok(s) -> bool:
    if not isinstance(s, str):
        return False
    try:
        datetime.fromisoformat(s.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def sanitize_changes(changes) -> list:
    out = []
    for c in changes or ():
        if not isinstance(c, dict) or not c.get("author") or not _iso_ok(c.get("time")):
            continue
        ok = (isinstance(c.get("id"), str) and isinstance(c.get("author"), str)
              and isinstance(c.get("files"), list)
              and all(isinstance(f, dict) and isinstance(f.get("path"), str)
                      and isinstance(f.get("added", []), list) and isinstance(f.get("removed", []), list)
                      and all(isinstance(x, str) for x in f.get("added", []) or [])
                      and all(isinstance(x, str) for x in f.get("removed", []) or [])
                      and f.get("status", "modified") in _STATUSES
                      for f in c["files"]))
        if ok:
            out.append(c)
            continue
        files = []
        for f in c.get("files") or []:
            if not isinstance(f, dict) or not isinstance(f.get("path"), str) or not f.get("path"):
                continue
            files.append({"path": f["path"],
                          "status": f.get("status") if f.get("status") in _STATUSES else "modified",
                          "binary": bool(f.get("binary")),
                          "added": [str(x) for x in (f.get("added") if isinstance(f.get("added"), list) else [])
                                    if x is not None],
                          "removed": [str(x) for x in (f.get("removed") if isinstance(f.get("removed"), list)
                                                       else []) if x is not None]})
        out.append({"id": str(c.get("id") or f"change{len(out)}"), "repo": str(c.get("repo") or ""),
                    "author": str(c["author"]), "time": c["time"], "forced": bool(c.get("forced")),
                    "files": files})
    return out


def sanitize_rows(rows, key: str, numeric: tuple, may_be_negative: tuple = ()) -> list:
    out = []
    for r in rows or ():
        if not isinstance(r, dict) or not isinstance(r.get(key), str) or not r.get(key):
            continue
        d = r.get("day")
        if isinstance(d, bool) or not isinstance(d, int):
            dv = _finite(d)
            if dv is None or dv != int(dv):
                continue
            d = int(dv)
        if d < 0:
            continue
        bad = [k for k in numeric if k in r and r[k] is not None
               and (isinstance(r[k], bool) or not isinstance(r[k], (int, float)) or not math.isfinite(r[k])
                    or abs(r[k]) > MAX_ABS
                    or (r[k] < 0 and k not in may_be_negative))]
        if not bad and r.get("day") == d:
            out.append(r)
            continue
        clean = {k: v for k, v in r.items() if k not in bad}
        clean["day"] = d
        out.append(clean)
    return out

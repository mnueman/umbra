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
    """A finite number within MAX_ABS, else None (huge ints included:
    math.isfinite(10**400) raises OverflowError)."""
    if isinstance(v, bool):
        return None
    try:
        f = float(v) if isinstance(v, (int, float)) else float(str(v).strip())
    except (TypeError, ValueError, OverflowError):
        return None
    return v if math.isfinite(f) and abs(f) <= MAX_ABS else None


def _iso_ok(s) -> bool:
    if not isinstance(s, str):
        return False
    try:
        datetime.fromisoformat(s.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def sanitize_changes(changes, report: dict | None = None) -> list:
    """Valid commits unchanged; malformed parts repaired; commits with no
    author or no valid time dropped and counted in report["dropped"]."""
    out = []
    rep = report if report is not None else {}
    rep.setdefault("dropped", 0)
    for c in changes or ():
        if not isinstance(c, dict) or not c.get("author") or not _iso_ok(c.get("time")):
            rep["dropped"] += 1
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


def sanitize_rows(rows, key: str, numeric: tuple, may_be_negative: tuple = (),
                  report: dict | None = None) -> list:
    """Valid rows unchanged; rows with no key or no valid day dropped and
    counted in report["dropped"]; bad numeric fields removed (absent) and
    counted in report["fields_removed"]."""
    out = []
    rep = report if report is not None else {}
    rep.setdefault("dropped", 0)
    rep.setdefault("fields_removed", 0)
    for r in rows or ():
        if not isinstance(r, dict) or not isinstance(r.get(key), str) or not r.get(key):
            rep["dropped"] += 1
            continue
        d = r.get("day")
        if isinstance(d, bool) or not isinstance(d, int):
            dv = _finite(d)
            if dv is None or float(dv) != int(dv):
                rep["dropped"] += 1
                continue
            d = int(dv)
        if d < 0 or d > 100_000:
            rep["dropped"] += 1
            continue
        bad = [k for k in numeric if k in r and r[k] is not None
               and (isinstance(r[k], bool) or not isinstance(r[k], (int, float)) or _finite(r[k]) is None
                    or (r[k] < 0 and k not in may_be_negative))]
        rep["fields_removed"] += len(bad)
        if not bad and r.get("day") == d:
            out.append(r)
            continue
        clean = {k: v for k, v in r.items() if k not in bad}
        clean["day"] = d
        out.append(clean)
    return out

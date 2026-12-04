"""PREREG-REAL-CODE-1: the code review pack on REAL open-source commit
history (benign by assumption): false-alert load.

    python code/tools/real_code_history.py <repos_dir> <out.json> ruff pydantic fastapi

Window: the 60 days ending at each repository's last commit; train days
0-29, scored 30-59. Author names are hashed (sha256, 12 hex) in every
result; the per-case detail stays local (never pushed).
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SEP = "\x01"


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:12]


def changes(repo: Path, since: str) -> list:
    out = subprocess.run(["git", "-C", str(repo), "log", f"--since={since}", "-p", "--no-color", "--no-renames",
                          f"--format=COMMIT{SEP}%H{SEP}%an{SEP}%aI"],
                         capture_output=True, text=True, encoding="utf-8", errors="replace", check=True).stdout
    res, cur, f = [], None, None
    for ln in out.split("\n"):
        if ln.startswith("COMMIT" + SEP):
            _c, sha, author, when = ln.split(SEP)
            cur = {"id": sha[:12], "repo": repo.name, "author": _h(author), "time": when, "forced": False, "files": []}
            res.append(cur)
            f = None
        elif ln.startswith("diff --git ") and cur is not None:
            path = ln.split(" b/", 1)[-1]
            f = {"path": path, "status": "modified", "binary": False, "added": [], "removed": []}
            cur["files"].append(f)
        elif f is None:
            continue
        elif ln.startswith("new file mode"):
            f["status"] = "added"
        elif ln.startswith("deleted file mode"):
            f["status"] = "deleted"
        elif ln.startswith("Binary files"):
            f["binary"] = True
        elif ln.startswith("+") and not ln.startswith("+++"):
            if len(f["added"]) < 2000:
                f["added"].append(ln[1:])
        elif ln.startswith("-") and not ln.startswith("---"):
            if len(f["removed"]) < 2000:
                f["removed"].append(ln[1:])
    return sorted(res, key=lambda c: (c["time"], c["id"]))


def evaluate(repo: Path) -> dict:
    from umbra_core import alerting
    from umbra_core.schemas import CaseV1, EntityRef, VerdictV1
    from umbra_platform.core import engine
    from umbra_platform.packs.code.pack import assemble, pack
    last = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%cs"], capture_output=True, text=True,
                          check=True).stdout.strip()
    end = date.fromisoformat(last)
    start = end - timedelta(days=59)
    ch = changes(repo, start.isoformat())
    w = assemble(ch, start.isoformat())
    r = engine.run(pack(), w)
    cases = r["cases"]
    cv = [CaseV1(case_id=f"{c['key']}|{c['day']}", engine="code", entity=EntityRef("user", c["key"][7:]),
                 day=c["day"], date="", risk=float(c["risk"]), families=tuple(c["families"]), agents=("Code review",),
                 channels=tuple(c["channels"]), techniques=tuple(c["subs"]), finding_ids=(), surfaced_via="corroborated",
                 verdict=VerdictV1(verdict="suspicious", confidence="medium", rubric=(), reason_code=None,
                                   injection_flag=False, residual_risk=float(c["risk"]), auto_clear="disabled"))
          for c in cases]
    s = alerting.alert_summary(alerting.build_incidents(cv, start.isoformat()))
    detail = []
    for c in cases:
        dday = (start + timedelta(days=c["day"])).isoformat()
        sig = Counter(h["signal"] for x in ch if x["author"] == c["key"][7:] and x["time"][:10] == dday
                      for h in w["hits"].get(x["id"], []))
        detail.append({"author": c["key"][7:], "day": c["day"], "families": c["families"],
                       "signals": sig.most_common(8)})
    return {"repo": repo.name, "window": [start.isoformat(), last], "commits": len(ch),
            "authors": len({c["author"] for c in ch}), "cases": len(cases),
            "alert_events": s["alert_events"], "alert_events_per_scored_day": round(s["alert_events"] / 30, 3),
            "families_of_cases": Counter(f for c in cases for f in c["families"]).most_common(),
            "cases_detail_local_only": detail}


def main(argv: list) -> int:
    repos, out = Path(argv[0]), Path(argv[1])
    rows = [evaluate(repos / n) for n in argv[2:]]
    for r in rows:
        print(json.dumps({k: v for k, v in r.items() if k != "cases_detail_local_only"}))
    out.write_text(json.dumps({"prereg": "PREREG-REAL-CODE-1.md", "repos": rows}, indent=1) + "\n",
                   encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

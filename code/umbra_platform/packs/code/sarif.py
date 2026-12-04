"""SARIF 2.1.0 (OASIS standard) adapter for the code pack
(PREREG-PLATFORM-P4). Any scanner that emits SARIF (semgrep, gitleaks,
checkov, trivy, CodeQL, bandit, gosec, eslint, ...) becomes a signal
source without per-scanner code: the format is language and vendor neutral.

Only results at level "error" or "warning" are kept ("note"/"none" are
informational). Each result maps to a finding on the file it names; the
caller attaches it to the change that touched that file.
Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
"""
from __future__ import annotations

import json

SARIF_VERSION = "2.1.0"
KEEP_LEVELS = ("error", "warning")


def parse(sarif: str | dict) -> list:
    """-> [{"tool", "rule", "level", "path", "line", "message"}] sorted;
    raises ValueError on a document that is not SARIF 2.1.0."""
    doc = json.loads(sarif) if isinstance(sarif, str) else sarif
    if str(doc.get("version")) != SARIF_VERSION or not isinstance(doc.get("runs"), list):
        raise ValueError("not a SARIF 2.1.0 document")
    out = []
    for run in doc["runs"]:
        tool = (((run.get("tool") or {}).get("driver") or {}).get("name")) or "unknown"
        rules = {r.get("id"): r for r in ((run.get("tool") or {}).get("driver") or {}).get("rules", []) or []}
        for res in run.get("results", []) or []:
            rule = res.get("ruleId") or ""
            level = res.get("level") or ((rules.get(rule) or {}).get("defaultConfiguration") or {}).get("level") \
                or "warning"
            if level not in KEEP_LEVELS:
                continue
            for loc in res.get("locations", []) or [{}]:
                phys = (loc or {}).get("physicalLocation") or {}
                path = ((phys.get("artifactLocation") or {}).get("uri") or "").lstrip("./")
                line = int(((phys.get("region") or {}).get("startLine")) or 0)
                out.append({"tool": str(tool), "rule": str(rule), "level": level, "path": path, "line": line,
                            "message": str(((res.get("message") or {}).get("text")) or "")[:300]})
    out.sort(key=lambda r: (r["path"], r["line"], r["tool"], r["rule"]))
    return out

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


def _d(x) -> dict:
    return x if isinstance(x, dict) else {}


def _l(x) -> list:
    return x if isinstance(x, list) else []


def _line(x) -> int:
    try:
        return max(0, int(x or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def parse(sarif: str | dict) -> list:
    """-> [{"tool", "rule", "level", "path", "line", "message"}] sorted;
    raises ValueError on a document that is not SARIF 2.1.0 (including
    text that is not JSON). Malformed parts of a valid document are
    skipped, never crashed on (v1.0 bulletproofing)."""
    try:
        doc = json.loads(sarif) if isinstance(sarif, (str, bytes)) else sarif
    except (ValueError, RecursionError) as e:
        raise ValueError("not a SARIF 2.1.0 document (not JSON)") from e
    if not isinstance(doc, dict) or str(doc.get("version")) != SARIF_VERSION or not isinstance(doc.get("runs"), list):
        raise ValueError("not a SARIF 2.1.0 document")
    out = []
    for run in doc["runs"]:
        run = _d(run)
        driver = _d(_d(run.get("tool")).get("driver"))
        tool = driver.get("name") or "unknown"
        rules = {str(r.get("id")): r for r in map(_d, _l(driver.get("rules")))}
        for res in map(_d, _l(run.get("results"))):
            rule = str(res.get("ruleId") or "")
            level = (res.get("level") or _d(_d(rules.get(rule)).get("defaultConfiguration")).get("level")
                     or "warning")
            if level not in KEEP_LEVELS:
                continue
            for loc in (_l(res.get("locations")) or [{}]):
                phys = _d(_d(loc).get("physicalLocation"))
                path = str(_d(phys.get("artifactLocation")).get("uri") or "").lstrip("./")
                line = _line(_d(phys.get("region")).get("startLine"))
                out.append({"tool": str(tool), "rule": rule, "level": level, "path": path, "line": line,
                            "message": str(_d(res.get("message")).get("text") or "")[:300]})
    out.sort(key=lambda r: (r["path"], r["line"], r["tool"], r["rule"]))
    return out

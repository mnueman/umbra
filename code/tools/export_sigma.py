"""Export the depth rule content (umbra_core.depth4: Discovery, Lateral
Movement, Collection, Impact, Command and Control, Credential Access) as
Sigma rules (https://sigmahq.io, vendor neutral, convertible to every
major SIEM query language with pySigma backends).

One rule per (tactic, sub-technique): logsource process_creation, the
variant regexes ORed on CommandLine with the Sigma 2.0 `re|i` modifiers
(case-insensitive, like the product). The rule id is a deterministic UUID
from the content, so re-exporting unchanged content gives identical files.
Purpose: let a SIEM pre-filter billions of events at ingest; Umbra still
does the scoring, corroboration and alerting.

    python code/tools/export_sigma.py <out_dir>
"""
from __future__ import annotations

import hashlib
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from umbra_core import depth4 as D  # noqa: E402

SIGMA_EXPORT_VERSION = "sigma-export-1.0.0"
TACTIC_TAG = {"Discovery": "discovery", "Lateral Movement": "lateral-movement", "Collection": "collection",
              "Impact": "impact", "Command and Control": "command-and-control",
              "Credential Access": "credential-access"}


def _q(s: str) -> str:
    """YAML single-quoted scalar (only ' needs escaping, doubled)."""
    return "'" + s.replace("'", "''") + "'"


def rules() -> list:
    out = []
    for tactic in sorted(D.TACTIC_TABLES):
        variants, twins = D.TACTIC_TABLES[tactic]
        for sub in sorted(variants):
            rows = variants[sub]
            body = "|".join(r[2] for r in rows)
            rid = uuid.UUID(hashlib.sha256(f"umbra:{tactic}:{sub}:{body}".encode()).hexdigest()[:32])
            fps = [t[2] for t in twins.get(sub, [])][:5]
            lines = [
                f"title: Umbra {tactic} {sub} command line",
                f"id: {rid}",
                "status: experimental",
                f"description: {_q(f'Exported from Umbra depth content ({D.DEPTH4_VERSION}); covers {len(rows)} public attack command-line variants. Umbra scores, corroborates and alerts; use this as an ingest pre-filter.')}",
                "author: Umbra (generated)",
                "references:",
                f"    - https://attack.mitre.org/techniques/{sub.replace('.', '/')}/",
                "tags:",
                f"    - attack.{TACTIC_TAG[tactic]}",
                f"    - attack.{sub.lower()}",
                "logsource:",
                "    category: process_creation",
                "detection:",
                "    selection:",
                "        CommandLine|re|i:",
            ]
            lines += [f"            - {_q(r[2])}" for r in rows]
            lines += ["    condition: selection", "falsepositives:"]
            lines += [f"    - {_q(x)}" for x in fps] or ["    - Unknown"]
            lines += ["level: medium", ""]
            out.append({"tactic": tactic, "sub": sub, "file": f"umbra_{TACTIC_TAG[tactic]}_{sub.lower().replace('.', '_')}.yml",
                        "text": "\n".join(lines), "regexes": [r[2] for r in rows], "samples": [r[1] for r in rows]})
    return out


def main(argv: list) -> int:
    out = Path(argv[0])
    out.mkdir(parents=True, exist_ok=True)
    rs = rules()
    for r in rs:
        (out / r["file"]).write_text(r["text"], encoding="utf-8", newline="\n")
    print({"rules": len(rs), "out": str(out), "version": SIGMA_EXPORT_VERSION})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

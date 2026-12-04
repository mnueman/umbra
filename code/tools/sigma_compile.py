"""P-SIGMA: compile SigmaHQ rules into umbra_core/sigma_rules.json.

    python code/tools/sigma_compile.py <sigma_repo_dir> [--out code/umbra_core/sigma_rules.json]

Build-time only (needs PyYAML; the core reads the JSON and needs nothing).
Selection, fixed: rules/linux/process_creation/*.yml and rules/linux/auditd/**/*.yml
of the SigmaHQ repository (Umbra never processes Windows event logs), status stable or test, level medium, high or critical. Every
rule outside the evaluator's subset (umbra_core.sigma) is refused and
counted by reason, never half-loaded. Output is canonical JSON (sorted
keys, rules sorted by id) so the same repository commit gives the same
bytes. Rules are licensed DRL 1.1: the pack carries the attribution.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from umbra_core.sigma import FIELD_MAP, MODIFIERS, parse_condition  # noqa: E402

LEVELS = ("medium", "high", "critical")
STATUS = ("stable", "test")
_TECH = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
_TACTICS = {
    "reconnaissance": "Reconnaissance", "resource-development": "Resource Development",
    "initial-access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation", "defense-evasion": "Stealth",
    "stealth": "Stealth", "defense-impairment": "Impair Defenses",
    "credential-access": "Credential Access", "discovery": "Discovery",
    "lateral-movement": "Lateral Movement", "collection": "Collection",
    "command-and-control": "Command and Control", "exfiltration": "Exfiltration", "impact": "Impact",
}


class Refused(Exception):
    pass


def _selection(raw, raw_fields: bool = False) -> list:
    """-> list of alternatives, each a list of [field, mods, values]."""
    alts = raw if isinstance(raw, list) else [raw]
    out = []
    for alt in alts:
        if not isinstance(alt, dict):
            raise Refused("keyword selection")
        fields = []
        for key, vals in sorted(alt.items()):
            parts = str(key).split("|")
            field, mods = parts[0], parts[1:]
            if not raw_fields and field not in FIELD_MAP:
                raise Refused(f"field {field}")
            bad = [m for m in mods if m not in MODIFIERS]
            if bad:
                raise Refused(f"modifier {bad[0]}")
            vs = vals if isinstance(vals, list) else [vals]
            for v in vs:
                if isinstance(v, (dict, list)):
                    raise Refused("nested value")
            if "re" in mods:
                for v in vs:
                    re.compile(str(v))
            fields.append([field, sorted(mods), [None if v is None else str(v) for v in vs]])
        out.append(fields)
    return out


def compile_rule(doc: dict) -> dict:
    if doc.get("status") not in STATUS:
        raise Refused(f"status {doc.get('status')}")
    if doc.get("level") not in LEVELS:
        raise Refused(f"level {doc.get('level')}")
    ls = doc.get("logsource") or {}
    if ls.get("product") != "linux":
        raise Refused("logsource")
    if ls.get("category") == "process_creation":
        category = "process_creation"
    elif ls.get("service") == "auditd" and not ls.get("category"):
        category = "auditd"
    else:
        raise Refused("logsource")
    det = dict(doc.get("detection") or {})
    cond = det.pop("condition", None)
    det.pop("timeframe", None)
    if not isinstance(cond, str):
        raise Refused("condition list")
    sels = {name: _selection(raw, category == "auditd") for name, raw in det.items()}
    try:
        parse_condition(cond, sorted(sels))
    except ValueError as e:
        raise Refused(f"condition: {e}") from e
    tags = [str(t).lower() for t in doc.get("tags") or ()]
    techs = sorted({m.group(1).upper() for t in tags if (m := _TECH.match(t))})
    tactics = sorted({_TACTICS[t.split(".", 1)[1]] for t in tags
                      if t.startswith("attack.") and t.split(".", 1)[1] in _TACTICS})
    return {"id": str(doc["id"]), "title": str(doc.get("title", "")), "level": doc["level"],
            "category": category,
            "techniques": techs, "tactics": tactics, "condition": cond, "selections": sels}


def main(argv: list) -> int:
    import yaml
    repo = Path(argv[0])
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else ROOT / "umbra_core" / "sigma_rules.json"
    rules, why = [], Counter()
    for p in sorted(list((repo / "rules" / "linux" / "process_creation").glob("*.yml"))
                    + list((repo / "rules" / "linux" / "auditd").rglob("*.yml"))):
        for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
            if not doc:
                continue
            try:
                rules.append(compile_rule(doc))
            except Refused as e:
                why[str(e).split(":")[0] if str(e).startswith("condition") else str(e)] += 1
            except (re.error, KeyError, TypeError) as e:
                why[f"error {type(e).__name__}"] += 1
    rules.sort(key=lambda r: r["id"])
    try:
        commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                                text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "unknown"
    pack = {"meta": {
        "source": "SigmaHQ/sigma rules/linux/process_creation + rules/linux/auditd", "commit": commit,
        "license": "Detection Rule License (DRL) 1.1, https://github.com/SigmaHQ/Detection-Rule-License",
        "attribution": "Rules by the SigmaHQ project and their individual authors (each rule's id "
                       "identifies it in the SigmaHQ repository). Compiled, not modified in meaning.",
        "selection": f"status in {STATUS}, level in {LEVELS}",
        "compiled": len(rules), "refused": dict(sorted(why.items()))},
        "rules": rules}
    out.write_text(json.dumps(pack, sort_keys=True, indent=0, ensure_ascii=False) + "\n",
                   encoding="utf-8", newline="\n")
    print(json.dumps(pack["meta"], indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

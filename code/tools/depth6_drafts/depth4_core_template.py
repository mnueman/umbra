"""v14 P-DEPTH4 (PREREG-v14-ADDENDUM-4): sub-technique depth for the four
tactics that claimed 0 (tactic, sub-technique) pairs in v13: Discovery
(TA0007), Lateral Movement (TA0008), Collection (TA0009), Impact (TA0040).

What a detector here is, stated plainly (same design as exec_cred.py and
impair.py). Each sub-technique has 2 or 3 frozen regular expressions over
the process command line, one per exploit VARIANT, and at least one
benign TWIN: the closest legitimate admin action, which must never fire.
A rule fires only when the command line matches; a binary name alone is
never enough. One RULE detector per tactic emits one finding per matched
sub-technique, under that tactic.

Provenance. Patterns follow public detection content (SigmaHQ
process_creation rules, Atomic Red Team tests, MITRE ATT&CK procedure
examples, public DFIR reports); no vendor or employer content. They were
drafted per tactic, then reviewed: every variant must match its own regex,
no twin may match any regex of any tactic, and no pattern may match the
synthetic benign baseline ("<process> --user uNNN"). The import-time
check below enforces the first two; tests/test_v14_depth4.py pins all.

Sub-technique IDs are the ATT&CK tactic pages' lists (checked on the live
site, v20.1, whose per-tactic sub counts equal the v19.2 denominators in
config.PER_TACTIC_SUBS) and are checked against the v19.2 revoked and
deprecated lists (attack_ids.py) at import.

Honest limits. A single command-line pattern sees only what one process
start shows. Sub-techniques that live in-process, in browsers, in web
APIs or on network gear are listed in SKIPPED with the reason and are not
claimed. Discovery commands are common admin activity: these rules target
the enumeration forms attackers use, and the twins are the look-up forms
admins use; real environments will still show admin enumeration, which is
why these rules corroborate (family RULE, not anchor-qualifying) rather
than open a case alone.
"""
from __future__ import annotations

import re

DEPTH4_VERSION = "depth4-1.2.0"   # 1.1.0: + Command and Control (P-DEPTH5); 1.2.0: + Credential Access (P-DEPTH6)
DEPTH4_SEED_OFFSET = 5600
DEPTH4_SALT = 0xD4D4C0DE  # dedicated stream; no other module draws from it

# @@TABLES@@

TACTIC_TABLES = {
    "Discovery": (DISCOVERY_VARIANTS, DISCOVERY_TWINS),
    "Lateral Movement": (LATERAL_VARIANTS, LATERAL_TWINS),
    "Collection": (COLLECTION_VARIANTS, COLLECTION_TWINS),
    "Impact": (IMPACT_VARIANTS, IMPACT_TWINS),
    # v14 P-DEPTH5 (PREREG-v14-ADDENDUM-8): Command and Control
    "Command and Control": (C2_VARIANTS, C2_TWINS),
    # v14 P-DEPTH6 (PREREG-v14-ADDENDUM-21): Credential Access
    "Credential Access": (CREDACCESS_VARIANTS, CREDACCESS_TWINS),
}
DETECTOR_OF_TACTIC = {
    "Discovery": "rule_discovery_cmd",
    "Lateral Movement": "rule_lateral_cmd",
    "Collection": "rule_collection_cmd",
    "Impact": "rule_impact_cmd",
    "Command and Control": "rule_c2_cmd",
    "Credential Access": "rule_credaccess_cmd",
}
# Frozen depth-world seed index per tactic (P-DEPTH5): explicit, so adding
# a tactic can never move an existing tactic's world.
WORLD_SEED_INDEX = {"Collection": 0, "Discovery": 1, "Impact": 2,
                    "Lateral Movement": 3, "Command and Control": 4,
                    "Credential Access": 5}
TACTIC_OF_DETECTOR = {d: t for t, d in DETECTOR_OF_TACTIC.items()}
TACTIC_OF_DEPTH4 = {sub: t for t, (v, _tw) in TACTIC_TABLES.items() for sub in v}
DEPTH4_SUBS = tuple(sorted(TACTIC_OF_DEPTH4))
_FLAGS = re.IGNORECASE


def _compile(table: dict) -> list:
    """[(sub, variant_id, compiled regex)] in frozen (sub, variant) order."""
    out = []
    for sub in sorted(table):
        for vid, _cmd, rx, _tag in sorted(table[sub], key=lambda v: v[0]):
            out.append((sub, vid, re.compile(rx, _FLAGS)))
    return out


RULES = {t: _compile(v) for t, (v, _tw) in TACTIC_TABLES.items()}


def match_subs(tactic: str, cmdline: str, decode: bool = True) -> list[str]:
    """Sorted distinct sub-techniques of `tactic` whose patterns match any
    view of the command line (raw, normalised argv0 and carets, decoded
    -EncodedCommand; v14 P-CMDNORM, umbra_core.cmdline)."""
    from .cmdline import cmdline_views
    views = cmdline_views(cmdline, decode)
    if not views:
        return []
    return sorted({sub for sub, _vid, rx in RULES[tactic]
                   if any(rx.search(v) for v in views)})


def depth4_subs(rec, tactic: str) -> list[str]:
    """Subs of `tactic` evidenced by the record's command line."""
    return match_subs(tactic, rec.cmdline)


def variant_rows() -> list[tuple]:
    """(tactic, sub, variant_id, cmdline, tag) for every variant, frozen order."""
    return [(t, sub, vid, cmd, tag)
            for t in sorted(TACTIC_TABLES)
            for sub in sorted(TACTIC_TABLES[t][0])
            for vid, cmd, _rx, tag in sorted(TACTIC_TABLES[t][0][sub], key=lambda v: v[0])]


def twin_rows() -> list[tuple]:
    """(tactic, sub, twin_id, cmdline) for every twin, frozen order."""
    return [(t, sub, tid, cmd)
            for t in sorted(TACTIC_TABLES)
            for sub in sorted(TACTIC_TABLES[t][1])
            for tid, cmd, _note in sorted(TACTIC_TABLES[t][1][sub], key=lambda v: v[0])]


def _self_check() -> None:
    """Import-time contract: every variant matches its own sub, no twin
    matches anything, every claimed sub has a twin, no ID is revoked or
    deprecated in ATT&CK v19.2, and each sub sits in exactly one tactic."""
    from .attack_ids import DEPRECATED, REVOKED
    problems = []
    for t, (variants, twins) in TACTIC_TABLES.items():
        for sub, vs in variants.items():
            if sub in REVOKED or sub in DEPRECATED:
                problems.append(f"{sub} revoked/deprecated in v19.2")
            if not twins.get(sub):
                problems.append(f"{sub} has no twin")
            for vid, cmd, _rx, _tag in vs:
                if sub not in match_subs(t, cmd):
                    problems.append(f"{sub}/{vid} does not match its own pattern")
        for sub, ts in twins.items():
            for tid, cmd, _note in ts:
                for t2 in TACTIC_TABLES:
                    hit = match_subs(t2, cmd)
                    if hit:
                        problems.append(f"twin {sub}/{tid} fires {t2} {hit}")
    seen: dict = {}
    for t, (variants, _tw) in TACTIC_TABLES.items():
        for sub in variants:
            if sub in seen:
                problems.append(f"{sub} in two tactics ({seen[sub]}, {t})")
            seen[sub] = t
    if problems:
        raise ValueError("depth4 content contract broken: " + "; ".join(problems))


_self_check()

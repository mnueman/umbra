"""v10 (Claude, Day 4 3 PM continuation): rule_lsass_tool, the lsass
detector narrowed to the credential-dump TOOL pattern (Muse Day 4 item 6,
prereg PREREG-v10.md R1).

Why. v8's rule_lsass_access reads only the lsass_access boolean, so it
cannot tell an attacker's dump from the documented admin twin
(privileged procdump of lsass, p 0.003/day in generate.py). Muse's
legitimate-twin test therefore kept it out of the RULE anchor and lsass
stays 0/5. Bromiley's "detect the tool first" is about the tool pattern,
which lives in the command line, not the boolean.

What fires. lsass_access AND the command line matches one of the frozen
TOOL patterns below. Sources (public detection content, read this run):
SigmaHQ proc_creation_win_rundll32_process_dump_via_comsvcs (comsvcs
MiniDump, including the #24 ordinal and the MiniDumpW export), Elastic
"Potential Credential Access via Windows Utilities" / "LSASS Memory Dump
Creation", Splunk ESCU "Dump LSASS via comsvcs DLL", the mimikatz
sekurlsa module names, and the nanodump / pypykatz / lsassy / handlekatz
tool names.

What does NOT fire. procdump -ma lsass. Sysinternals procdump is a
sanctioned admin tool and the generator's benign twin uses exactly that
form, so it is excluded from the anchor pattern set on purpose. Its
attacker use is the known evasion of this rule (an attacker who uses
procdump looks like the admin twin); PROCDUMP_LSASS is kept so the
evasion is measured and reported, never silently counted.

Caret and quote obfuscation (c^omsvcs, "comsvcs.dll") is normalised
before matching (cmd.exe drops carets and quotes); renaming comsvcs.dll
to another path still matches the MiniDump export, renaming the export
is not possible without patching the DLL.
"""

from __future__ import annotations

import re

_FLAGS = re.IGNORECASE

# variant id -> frozen regex (anchor patterns). Sorted for a stable order.
LSASS_TOOL_PATTERNS = {
    "comsvcs_minidump": r"comsvcs(\.dll)?\W+(minidumpw?|#[+-]?0*(24|65560))\b",
    "handlekatz": r"\bhandlekatz",
    "lsassy": r"\blsassy\b",
    "mimikatz_module": r"\bsekurlsa::(logonpasswords|minidump|wdigest|msv|ekeys)\b|\bmimikatz\b",
    "nanodump": r"\bnanodump\b",
    "pypykatz_live": r"\bpypykatz\b.*\blive\b",
}
LSASS_TOOL_RULES = [(k, re.compile(v, _FLAGS))
                    for k, v in sorted(LSASS_TOOL_PATTERNS.items())]

# The admin twin form, reported as an evasion class, never an anchor.
PROCDUMP_LSASS = re.compile(r"\bprocdump(64)?(\.exe)?\b.*-ma\b.*\blsass", _FLAGS)

BENIGN_PROCDUMP_CMDLINE = (
    "procdump64.exe -accepteula -ma lsass.exe C:\\Windows\\Temp\\lsass.dmp")


def normalise(cmdline: str) -> str:
    """cmd.exe strips carets and double quotes before execution, so an
    attacker's c^om"svcs" runs as comsvcs. Match what actually runs."""
    return cmdline.replace("^", "").replace('"', "")


def tool_variant(cmdline: str, decode: bool = True) -> str:
    """The first anchor pattern that matches, or ''."""
    if not cmdline:
        return ""
    from .cmdline import cmdline_views          # v14 P-CMDNORM
    views = [normalise(v) for v in cmdline_views(cmdline, decode)]
    for vid, rx in LSASS_TOOL_RULES:
        if any(rx.search(s) for s in views):
            return vid
    return ""


def lsass_tool_hit(rec) -> bool:
    return bool(rec.lsass_access and tool_variant(rec.cmdline))


# Adversarial variants for the evasion table (R1 report): the cmdline an
# attacker might use and whether the narrowed rule SHOULD fire.
EVASION_CASES = [
    ("comsvcs_by_name", "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 672 C:\\t\\l.dmp full", True),
    ("comsvcs_ordinal", "rundll32.exe comsvcs.dll #24 672 C:\\t\\l.dmp full", True),
    ("comsvcs_ordinal_plus", "rundll32 comsvcs.dll,#+0024 672 l.dmp full", True),
    ("comsvcs_caret", "rundll32.exe c^omsv^cs.dll, Mini^Dump 672 l.dmp full", True),
    ("comsvcs_ordinal_wrap", "rundll32.exe comsvcs.dll #65560 672 l.dmp full", True),
    ("comsvcs_ordinal_minus", "rundll32.exe comsvcs.dll,#-4294967272 672 l.dmp full", False),
    ("comsvcs_quoted", "rundll32.exe \"comsvcs.dll\" MiniDumpW 672 l.dmp full", True),
    ("comsvcs_copied_dll", "rundll32.exe C:\\Users\\Public\\comsvcs.dll MiniDump 672 l.dmp full", True),
    ("mimikatz_inline", "m64.exe privilege::debug sekurlsa::logonpasswords exit", True),
    ("nanodump_fork", "nanodump.x64.exe --fork --write C:\\t\\n.dmp", True),
    ("pypykatz_live", "pypykatz live lsa", True),
    ("lsassy_remote", "lsassy -u adm -p x 10.0.0.12", True),
    ("procdump_attacker", "procdump64.exe -accepteula -ma lsass.exe C:\\t\\l.dmp", False),
    ("procdump_clone_flag", "procdump.exe -r -ma lsass.exe l.dmp", False),
    ("renamed_dumper", "svc_upd.exe -p 672 -o C:\\t\\x.bin", False),
    ("taskmgr_gui_dump", "taskmgr.exe", False),
]


def evasion_table() -> dict:
    rows = []
    for vid, cmd, expect in EVASION_CASES:
        got = bool(tool_variant(cmd))
        rows.append({"variant": vid, "expected_fire": expect, "fires": got,
                     "procdump_form": bool(PROCDUMP_LSASS.search(normalise(cmd))),
                     "ok": got == expect})
    return {"rows": rows, "fires": sum(r["fires"] for r in rows),
            "evades": [r["variant"] for r in rows if not r["fires"]],
            "all_as_expected": all(r["ok"] for r in rows)}

"""Wire rule_credaccess_cmd (P-DEPTH6, PREREG-v14-ADDENDUM-21)."""
import pathlib


def edit(path, pairs):
    p = pathlib.Path(path)
    s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        c = s.count(old)
        assert c == n, (path, old[:80], c)
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")


edit("umbra_core/detectors.py", [
    ('    "rule_c2_cmd": ("RULE", "Command and Control", "T1090", 1.5),\n',
     '    "rule_c2_cmd": ("RULE", "Command and Control", "T1090", 1.5),\n'
     '    # v14 P-DEPTH6 (PREREG-v14-ADDENDUM-21)\n'
     '    "rule_credaccess_cmd": ("RULE", "Credential Access", "T1552", 1.5),\n', 1),
    ('    "rule_c2_cmd": "exec",\n', '    "rule_c2_cmd": "exec",\n    "rule_credaccess_cmd": "exec",\n', 1),
    ('    "rule_c2_cmd": frozenset({"cmdline", "process"}),\n',
     '    "rule_c2_cmd": frozenset({"cmdline", "process"}),\n'
     '    "rule_credaccess_cmd": frozenset({"cmdline", "process"}),\n', 1),
    ('    "rule_c2_cmd": lambda r: bool(depth4_subs(r, "Command and Control")),\n',
     '    "rule_c2_cmd": lambda r: bool(depth4_subs(r, "Command and Control")),\n'
     '    "rule_credaccess_cmd": lambda r: bool(depth4_subs(r, "Credential Access")),\n', 1),
])
edit("umbra_core/risk.py", [
    ('    "rule_c2_cmd": (False,\n',
     '    "rule_credaccess_cmd": (False,\n'
     '        "Not pre-registered as an anchor (PREREG-v14-ADDENDUM-21 P-DEPTH6 is "\n'
     '        "a coverage change: the rule corroborates, it never opens a case "\n'
     '        "alone); planted twins are measured in the depth4 world."),\n'
     '    "rule_c2_cmd": (False,\n', 1),
])
print("wired rule_credaccess_cmd")

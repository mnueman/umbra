"""Wire rule_c2_cmd (P-DEPTH5) and the frozen depth-world seed map."""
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
    ('    "rule_impact_cmd": ("RULE", "Impact", "T1561", 1.5),\n',
     '    "rule_impact_cmd": ("RULE", "Impact", "T1561", 1.5),\n'
     '    # v14 P-DEPTH5 (PREREG-v14-ADDENDUM-8)\n'
     '    "rule_c2_cmd": ("RULE", "Command and Control", "T1090", 1.5),\n', 1),
    ('    "rule_impact_cmd": "exec",\n',
     '    "rule_impact_cmd": "exec",\n    "rule_c2_cmd": "exec",\n', 1),
    ('    "rule_impact_cmd": frozenset({"cmdline", "process"}),\n',
     '    "rule_impact_cmd": frozenset({"cmdline", "process"}),\n'
     '    "rule_c2_cmd": frozenset({"cmdline", "process"}),\n', 1),
    ('    "rule_impact_cmd": lambda r: bool(depth4_subs(r, "Impact")),\n',
     '    "rule_impact_cmd": lambda r: bool(depth4_subs(r, "Impact")),\n'
     '    "rule_c2_cmd": lambda r: bool(depth4_subs(r, "Command and Control")),\n', 1),
])
edit("umbra_core/risk.py", [
    ('    "rule_impact_cmd": (False,\n',
     '    "rule_c2_cmd": (False,\n'
     '        "Not pre-registered as an anchor (PREREG-v14-ADDENDUM-8 P-DEPTH5 is "\n'
     '        "a coverage change: the rule corroborates, it never opens a case "\n'
     '        "alone); planted twins are measured in the depth4 world."),\n'
     '    "rule_impact_cmd": (False,\n', 1),
])
edit("umbra_val/depth4.py", [
    ('    k = sorted(TACTIC_TABLES).index(tactic)\n',
     '    k = WORLD_SEED_INDEX[tactic]   # P-DEPTH5: frozen, adding a tactic moves no world\n', 1),
])
print("wired rule_c2_cmd and the frozen world seed map")

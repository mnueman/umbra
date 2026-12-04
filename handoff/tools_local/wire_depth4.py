"""Wire umbra_core.depth4 into the detector bank, the RULE-anchor verdict
table, onboarding's sub-pair map and the raw rule pass (P-DEPTH4)."""
import pathlib

D4 = (("rule_discovery_cmd", "Discovery", "T1087"),
      ("rule_lateral_cmd", "Lateral Movement", "T1021"),
      ("rule_collection_cmd", "Collection", "T1560"),
      ("rule_impact_cmd", "Impact", "T1561"))


def edit(path, pairs):
    p = pathlib.Path(path)
    s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        c = s.count(old)
        assert c == n, (path, old[:80], c)
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")


reg = "".join(f'    "{d}": ("RULE", "{t}", "{tech}", 1.5),\n' for d, t, tech in D4)
chan = "".join(f'    "{d}": "exec",\n' for d, _t, _x in D4)
root = "".join(f'    "{d}": frozenset({{"cmdline", "process"}}),\n' for d, _t, _x in D4)
rules = "".join(f'    "{d}": lambda r: bool(depth4_subs(r, "{t}")),\n' for d, t, _x in D4)

edit("umbra_core/detectors.py", [
    ('from .cov1517 import (auth_dll_subs, cov_subs, parent_spoof_subs,',
     'from .depth4 import TACTIC_OF_DETECTOR as _D4_TACTIC, depth4_subs\n'
     'from .cov1517 import (auth_dll_subs, cov_subs, parent_spoof_subs,', 1),
    ('    "rule_cov_webshell": ("RULE", "Persistence", "T1505", 1.5),\n',
     '    "rule_cov_webshell": ("RULE", "Persistence", "T1505", 1.5),\n'
     '    # v14 P-DEPTH4 (PREREG-v14-ADDENDUM-4): one cmdline RULE per tactic\n'
     '    # that claimed 0 sub-technique pairs in v13. The technique here is a\n'
     '    # placeholder; the emission step sets technique and sub per match.\n'
     + reg, 1),
    ('    "rule_cov_webshell": "files",\n',
     '    "rule_cov_webshell": "files",\n'
     '    # v14 P-DEPTH4: command-line rules read process-creation telemetry.\n'
     + chan, 1),
    ('    "rule_cov_webshell": frozenset({"file_mods", "powershell", "process"}),\n',
     '    "rule_cov_webshell": frozenset({"file_mods", "powershell", "process"}),\n'
     '    # v14 P-DEPTH4\n' + root, 1),
    ('    "rule_cov_webshell": lambda r: bool(webshell_subs(r)),\n}',
     '    "rule_cov_webshell": lambda r: bool(webshell_subs(r)),\n'
     '    # v14 P-DEPTH4\n' + rules + '}', 1),
    ('        if det_id == "rule_impair_defense":\n',
     '        if det_id in _D4_TACTIC:\n'
     '            # v14 P-DEPTH4: one finding per matched sub, under the\n'
     '            # detector\'s tactic, technique = the sub\'s parent.\n'
     '            tactic4 = _D4_TACTIC[det_id]\n'
     '            return [self._make_finding(\n'
     '                det_id, family, tactic4, sub.split(".")[0],\n'
     '                pct, weight, rec, ev_counter, raw[det_id], CHANNEL[det_id],\n'
     '                sub_technique=sub) for sub in depth4_subs(rec, tactic4)]\n'
     '        if det_id == "rule_impair_defense":\n', 1),
])

verdict = ('        "Not pre-registered as an anchor (PREREG-v14-ADDENDUM-4 P-DEPTH4 is "\n'
           '        "a coverage change: the rule corroborates, it never opens a case "\n'
           '        "alone); planted twins are measured in the depth4 world."),\n')
edit("umbra_core/risk.py", [
    ('    "rule_cov_webshell": (False,\n'
     '        "Not pre-registered as an anchor this run (P-COV is a coverage "\n'
     '        "change); planted twins pass, anchoring is a Day 5 decision."),\n}',
     '    "rule_cov_webshell": (False,\n'
     '        "Not pre-registered as an anchor this run (P-COV is a coverage "\n'
     '        "change); planted twins pass, anchoring is a Day 5 decision."),\n'
     + "".join(f'    "{d}": (False,\n' + verdict for d, _t, _x in D4) + '}', 1),
])

edit("umbra_core/ocsf.py", [
    ('    put("rule_lsass_tool", "Credential Access", "T1003.001")  # detectors.py emits this sub\n',
     '    put("rule_lsass_tool", "Credential Access", "T1003.001")  # detectors.py emits this sub\n'
     '    from .depth4 import DETECTOR_OF_TACTIC, TACTIC_OF_DEPTH4\n'
     '    for sub, t in TACTIC_OF_DEPTH4.items():      # v14 P-DEPTH4\n'
     '        put(DETECTOR_OF_TACTIC[t], t, sub)\n', 1),
    ('    from .impair import impair_subs\n    from .lsass_tool import tool_variant\n',
     '    from .impair import impair_subs\n    from .lsass_tool import tool_variant\n'
     '    from .depth4 import DETECTOR_OF_TACTIC, TACTIC_TABLES, match_subs\n', 1),
    ('                found += [("rule_cred" + tag, s) for s in cred_subs(r)]\n',
     '                found += [("rule_cred" + tag, s) for s in cred_subs(r)]\n'
     '                for t4 in sorted(TACTIC_TABLES):          # v14 P-DEPTH4\n'
     '                    found += [(DETECTOR_OF_TACTIC[t4] + tag, s)\n'
     '                              for s in match_subs(t4, text)]\n', 1),
])
print("wired")

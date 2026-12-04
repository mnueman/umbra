"""P-CMDNORM follow-up: a decode flag so the onboarding rule pass can
attribute each hit to exactly one provenance (plain text vs decoded -enc)."""
import pathlib


def edit(path, pairs):
    p = pathlib.Path(path)
    s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        c = s.count(old)
        assert c == n, (path, old[:80], c)
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")


edit("umbra_core/cmdline.py", [
    ('''def cmdline_views(cmd: str) -> tuple[str, ...]:
    """Distinct non-empty views, in fixed order: raw, normalised, decoded,
    normalised(decoded). Empty tuple for an empty command line."""
    if not cmd:
        return ()
    out: list[str] = []
    dec = decoded_powershell(cmd)''',
     '''def cmdline_views(cmd: str, decode: bool = True) -> tuple[str, ...]:
    """Distinct non-empty views, in fixed order: raw, normalised, decoded,
    normalised(decoded). Empty tuple for an empty command line.
    decode=False omits the decoded views (the onboarding rule pass uses it
    to attribute a hit to the plain text or to the decoded text, never
    both)."""
    if not cmd:
        return ()
    out: list[str] = []
    dec = decoded_powershell(cmd) if decode else ""''', 1),
])
edit("umbra_core/exec_cred.py", [
    ('''def match_subs(rules: list, cmdline: str) -> list[str]:''',
     '''def match_subs(rules: list, cmdline: str, decode: bool = True) -> list[str]:''', 1),
    ('''    views = cmdline_views(cmdline)
    if not views:
        return []
    return sorted({sub for sub, _vid, rx, _tag in rules''',
     '''    views = cmdline_views(cmdline, decode)
    if not views:
        return []
    return sorted({sub for sub, _vid, rx, _tag in rules''', 1),
])
edit("umbra_core/impair.py", [
    ('''def _impair_views(cmdline: str) -> list[str]:''',
     '''def _impair_views(cmdline: str, decode: bool = True) -> list[str]:''', 1),
    ('''    return sorted({normalise(v) for v in cmdline_views(cmdline)})''',
     '''    return sorted({normalise(v) for v in cmdline_views(cmdline, decode)})''', 1),
    ('''def impair_variant(cmdline: str) -> list[str]:
    views = _impair_views(cmdline)''',
     '''def impair_match(cmdline: str, decode: bool = True) -> list[str]:
    """Subs whose impair patterns match (the rec-free form of impair_subs)."""
    if not cmdline:
        return []
    views = _impair_views(cmdline, decode)
    return sorted({sub for sub, _v, rx, _t in IMPAIR_RULES
                   if any(rx.search(s) for s in views)})


def impair_variant(cmdline: str) -> list[str]:
    views = _impair_views(cmdline)''', 1),
])
edit("umbra_core/lsass_tool.py", [
    ('''def tool_variant(cmdline: str) -> str:''',
     '''def tool_variant(cmdline: str, decode: bool = True) -> str:''', 1),
    ('''    views = [normalise(v) for v in cmdline_views(cmdline)]''',
     '''    views = [normalise(v) for v in cmdline_views(cmdline, decode)]''', 1),
])
edit("umbra_core/ocsf.py", [
    ('''    from .exec_cred import cred_subs, exec_subs
    from .impair import impair_subs
    from .lsass_tool import tool_variant
    from .depth4 import DETECTOR_OF_TACTIC, TACTIC_TABLES, match_subs''',
     '''    from .exec_cred import CRED_RULES, EXEC_RULES
    from .exec_cred import match_subs as ec_match
    from .impair import impair_match
    from .lsass_tool import tool_variant
    from .depth4 import DETECTOR_OF_TACTIC, TACTIC_TABLES, match_subs''', 1),
    ('''                r = SimpleNamespace(cmdline=text, process=e.get("process", ""), lsass_access=la)
                found += [("rule_impair_defense" + tag, s) for s in impair_subs(r)]
                found += [("rule_exec" + tag, s) for s in exec_subs(r)]
                found += [("rule_cred" + tag, s) for s in cred_subs(r)]''',
     '''                # v14: the matchers see the shared views; the plain pass
                # does not decode, so a hit is attributed to the plain text
                # or to the decoded text, never to both.
                dc = bool(tag)
                found += [("rule_impair_defense" + tag, s) for s in impair_match(text, dc)]
                found += [("rule_exec" + tag, s) for s in ec_match(EXEC_RULES, text, dc)]
                found += [("rule_cred" + tag, s) for s in ec_match(CRED_RULES, text, dc)]''', 1),
])
print("decode flag wired")

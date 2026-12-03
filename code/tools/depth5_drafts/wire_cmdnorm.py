"""P-CMDNORM wiring: every command-line rule matches the union over
umbra_core.cmdline.cmdline_views."""
import pathlib


def edit(path, pairs):
    p = pathlib.Path(path)
    s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        c = s.count(old)
        assert c == n, (path, old[:80], c)
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")


edit("umbra_core/exec_cred.py", [
    ('''def match_subs(rules: list, cmdline: str) -> list[str]:
    """Subs whose variant regex matches the cmdline (sorted, unique)."""
    if not cmdline:
        return []
    return sorted({sub for sub, _vid, rx, _tag in rules if rx.search(cmdline)})''',
     '''def match_subs(rules: list, cmdline: str) -> list[str]:
    """Subs whose variant regex matches any view of the cmdline (raw,
    normalised argv0 and carets, decoded -EncodedCommand; v14 P-CMDNORM),
    sorted and unique."""
    from .cmdline import cmdline_views
    views = cmdline_views(cmdline)
    if not views:
        return []
    return sorted({sub for sub, _vid, rx, _tag in rules
                   if any(rx.search(v) for v in views)})''', 1),
])
edit("umbra_core/impair.py", [
    ('''def impair_subs(rec) -> list[str]:
    if not rec.cmdline:
        return []
    s = normalise(rec.cmdline)
    return sorted({sub for sub, _v, rx, _t in IMPAIR_RULES if rx.search(s)})


def impair_variant(cmdline: str) -> list[str]:
    s = normalise(cmdline)
    return sorted(f"{sub}:{vid}" for sub, vid, rx, _t in IMPAIR_RULES if rx.search(s))''',
     '''def _impair_views(cmdline: str) -> list[str]:
    """impair's own normalise (carets and quotes removed) applied to every
    shared view (v14 P-CMDNORM: adds bare argv0 and decoded -enc)."""
    from .cmdline import cmdline_views
    return sorted({normalise(v) for v in cmdline_views(cmdline)})


def impair_subs(rec) -> list[str]:
    if not rec.cmdline:
        return []
    views = _impair_views(rec.cmdline)
    return sorted({sub for sub, _v, rx, _t in IMPAIR_RULES
                   if any(rx.search(s) for s in views)})


def impair_variant(cmdline: str) -> list[str]:
    views = _impair_views(cmdline)
    return sorted(f"{sub}:{vid}" for sub, vid, rx, _t in IMPAIR_RULES
                  if any(rx.search(s) for s in views))''', 1),
])
edit("umbra_core/lsass_tool.py", [
    ('''    if not cmdline:
        return ""
    s = normalise(cmdline)
    for vid, rx in LSASS_TOOL_RULES:
        if rx.search(s):
            return vid
    return ""''',
     '''    if not cmdline:
        return ""
    from .cmdline import cmdline_views          # v14 P-CMDNORM
    views = [normalise(v) for v in cmdline_views(cmdline)]
    for vid, rx in LSASS_TOOL_RULES:
        if any(rx.search(s) for s in views):
            return vid
    return ""''', 1),
])
edit("umbra_core/ocsf.py", [
    ('''    writes bare names, so this changes nothing in scoring."""
    m = _ARGV0.match(cmd or "")
    if not m:
        return cmd or ""
    argv0 = (m.group(1) or m.group(2)).replace("/", "\\\\").rsplit("\\\\", 1)[-1]
    return argv0 + cmd[m.end():]''',
     '''    writes bare names, so this changes nothing in scoring.
    v14: delegates to umbra_core.cmdline (one implementation)."""
    from .cmdline import canonical_argv0
    return canonical_argv0(cmd)''', 1),
    ('''    decoded text too, so encoding alone does not hide a known command."""
    m = _ENC.search(cmd or "")
    if not m:
        return ""
    import base64
    b = m.group(1)
    try:
        return base64.b64decode(b + "=" * (-len(b) % 4)).decode("utf-16le")
    except (ValueError, UnicodeDecodeError):
        return ""''',
     '''    decoded text too, so encoding alone does not hide a known command.
    v14: delegates to umbra_core.cmdline (one implementation)."""
    from .cmdline import decoded_powershell
    return decoded_powershell(cmd)''', 1),
])
print("cmdnorm wired")

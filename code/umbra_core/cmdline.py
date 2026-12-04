"""umbra_core.cmdline: one definition of "the command line a rule sees".

v14 P-CMDNORM (PREREG-v14-ADDENDUM-9). Every command-line RULE in the core
(exec_cred, depth4, impair, the lsass tool pattern, and the onboarding rule
pass in ocsf) matches the UNION over cmdline_views(cmd):

  1. raw         the string as collected (always present, so no rule can
                 lose a match it would have on the raw text);
  2. normalised  argv0 reduced to a bare file name, so a rule anchored at
                 "^net" also sees '"C:\\Windows\\System32\\net.exe" user'
                 (Security 4688 / Sysmon 1 write a quoted full path), and
                 cmd.exe caret escapes removed ("us^er" -> "user");
  3. decoded     the text behind PowerShell -EncodedCommand (-enc, -e, -ec),
                 base64 of UTF-16LE, and its normalised form.

Pure functions, no state. The synthetic generator writes bare argv0 with no
carets and no -EncodedCommand, so on the synthetic worlds views 2 and 3
either equal the raw text or are empty (measured: P-CMDNORM criterion 2).
"""
from __future__ import annotations

import base64
import re

_ARGV0 = re.compile(r'^\s*(?:"([^"]+)"|(\S+))')
_ENC = re.compile(r"(?i)\s-e(?:nc(?:odedcommand)?|c)?\s+([A-Za-z0-9+/=]{16,})")


def canonical_argv0(cmd: str) -> str:
    """argv0 as a bare file name: '"C:\\x\\net.exe" user' -> 'net.exe user',
    'C:/x/reg.exe save' -> 'reg.exe save'. Other text is untouched."""
    m = _ARGV0.match(cmd or "")
    if not m:
        return cmd or ""
    argv0 = (m.group(1) or m.group(2)).replace("/", "\\").rsplit("\\", 1)[-1]
    return argv0 + cmd[m.end():]


def strip_carets(cmd: str) -> str:
    """Remove cmd.exe caret escapes ("wev^tutil" runs as "wevtutil")."""
    return (cmd or "").replace("^", "")


def decoded_powershell(cmd: str) -> str:
    """Text behind PowerShell -EncodedCommand, or "" when absent or not
    decodable (base64 of UTF-16LE)."""
    m = _ENC.search(cmd or "")
    if not m:
        return ""
    b = m.group(1)
    try:
        return base64.b64decode(b + "=" * (-len(b) % 4)).decode("utf-16le")
    except (ValueError, UnicodeDecodeError):
        return ""


def normalised(cmd: str) -> str:
    """View 2: bare argv0, caret escapes removed."""
    return strip_carets(canonical_argv0(cmd))


def cmdline_views(cmd: str, decode: bool = True) -> tuple[str, ...]:
    """Distinct non-empty views, in fixed order: raw, normalised, decoded,
    normalised(decoded). Empty tuple for an empty command line.
    decode=False omits the decoded views (the onboarding rule pass uses it
    to attribute a hit to the plain text or to the decoded text, never
    both)."""
    if not cmd:
        return ()
    out: list[str] = []
    dec = decoded_powershell(cmd) if decode else ""
    for v in (cmd, normalised(cmd), dec, normalised(dec) if dec else ""):
        if v and v not in out:
            out.append(v)
    return tuple(out)


def any_view_matches(rx: re.Pattern, cmd: str) -> bool:
    """True when the compiled regex matches any view."""
    return any(rx.search(v) for v in cmdline_views(cmd))

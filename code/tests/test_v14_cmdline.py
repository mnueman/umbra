"""v14 P-CMDNORM: every command-line rule sees raw, normalised and decoded
views (umbra_core.cmdline). Real Windows telemetry writes argv0 as a quoted
full path; cmd.exe carets and PowerShell -EncodedCommand hide known text."""
import base64

import pytest

from umbra_core.cmdline import (canonical_argv0, cmdline_views, decoded_powershell,
                                normalised, strip_carets)
from umbra_core.exec_cred import CRED_RULES, EXEC_RULES, match_subs
from umbra_core.impair import impair_variant
from umbra_core.lsass_tool import tool_variant

REG_SAVE = "reg.exe save HKLM\\sam C:\\t\\s"


def _enc(text):
    return base64.b64encode(text.encode("utf-16le")).decode()


def test_views_basic_shapes():
    assert cmdline_views("") == ()
    assert cmdline_views("notepad.exe --user u001") == ("notepad.exe --user u001",)
    q = '"C:\\Windows\\System32\\net.exe" user /domain'
    assert cmdline_views(q) == (q, "net.exe user /domain")
    assert canonical_argv0("C:/Windows/System32/reg.exe save x") == "reg.exe save x"
    assert strip_carets("wev^tutil cl Sec^urity") == "wevtutil cl Security"
    assert normalised('"C:\\x\\ne^t.exe" use') == "net.exe use"


def test_decoded_powershell():
    assert decoded_powershell("powershell.exe -enc " + _enc("whoami /all")) == "whoami /all"
    assert decoded_powershell("powershell.exe -EncodedCommand " + _enc("Get-Process")) == "Get-Process"
    assert decoded_powershell("powershell.exe -c Get-Process") == ""
    assert decoded_powershell("powershell.exe -enc not_base64_at_all!!") == ""


def test_raw_view_is_always_first_so_no_match_is_lost():
    for cmd in ('"C:\\a\\b.exe" x', "a^b c", "powershell -enc " + _enc("x y z")):
        assert cmdline_views(cmd)[0] == cmd


@pytest.mark.parametrize("cmd", [
    REG_SAVE,
    '"C:\\Windows\\System32\\reg.exe" save HKLM\\sam C:\\t\\s',
    "C:\\Windows\\System32\\reg.exe save HKLM\\sam C:\\t\\s",
    "r^eg.exe save HKLM\\sam C:\\t\\s",
    "powershell.exe -enc " + _enc(REG_SAVE),
], ids=["bare", "quoted_full_path", "unquoted_full_path", "caret", "encoded"])
def test_exec_cred_rules_see_every_view(cmd):
    assert "T1003.002" in match_subs(CRED_RULES, cmd)


def test_impair_rules_see_quoted_full_path():
    assert impair_variant('"C:\\Windows\\System32\\wevtutil.exe" sl Security /e:false')


def test_lsass_tool_sees_quoted_full_path():
    cmd = ('"C:\\Windows\\System32\\rundll32.exe" C:\\Windows\\System32\\comsvcs.dll, '
           'MiniDump 624 C:\\t\\l.dmp full')
    assert tool_variant(cmd) == "comsvcs_minidump"


def test_depth4_rules_see_quoted_full_path_and_carets():
    from umbra_core.depth4 import match_subs as d4
    assert "T1087.002" in d4("Discovery", '"C:\\Windows\\System32\\net.exe" user /domain')
    assert "T1087.002" in d4("Discovery", "net.exe us^er /domain")


def test_baseline_still_never_fires_any_view():
    for p in ("powershell.exe", "cmd.exe", "net.exe", "reg.exe", "bash"):
        for u in ("u001", "u123"):
            cmd = f"{p} --user {u}"
            assert match_subs(CRED_RULES, cmd) == [] and match_subs(EXEC_RULES, cmd) == []

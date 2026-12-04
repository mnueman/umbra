"""P-SIGMA: the Sigma evaluator (umbra_core.sigma) on hand-written rules
and events (no third-party data in tests)."""
import pytest

from umbra_core import agnostic, sigma
from umbra_core.sigma import compile_selection, match_event, parse_condition


def _rule(selections, condition, level="high", techniques=("T1033",), tactics=("Discovery",)):
    return {"id": "r1", "title": "t", "level": level, "techniques": list(techniques),
            "tactics": list(tactics), "condition": condition, "selections": selections,
            "ast": parse_condition(condition, sorted(selections)),
            "compiled": {k: compile_selection(v) for k, v in selections.items()}}


def _proc(cmd, path="C:\\Windows\\System32\\whoami.exe", **kw):
    return dict({"class_uid": 1007, "day": "2026-01-05", "user": "alice", "process": path.split("\\")[-1],
                 "process_path": path, "cmd_line": cmd}, **kw)


def test_all_of_selections_and_endswith_contains():
    r = _rule({"selection_img": [[["Image", ["endswith"], ["\\whoami.exe"]]],
                                 [["OriginalFileName", [], ["whoami.exe"]]]],
               "selection_cli": [[["CommandLine", ["contains"], [" /priv", " -priv"]]]]},
              "all of selection_*")
    assert match_event(_proc("whoami /priv"), [r]) == [r]
    assert match_event(_proc("whoami /all"), [r]) == []
    assert match_event(_proc("WHOAMI.EXE /PRIV", path="C:\\x\\WHOAMI.EXE"), [r]) == [r]   # case-insensitive


def test_not_filter_and_missing_field_semantics():
    r = _rule({"selection": [[["CommandLine", ["contains"], ["vssadmin"]]]],
               "filter_main": [[["ParentImage", ["endswith"], ["\\backup.exe"]]]]},
              "selection and not 1 of filter_main*")
    assert match_event(_proc("vssadmin delete shadows"), [r]) == [r]       # no parent: filter false
    assert match_event(_proc("vssadmin delete shadows", parent_process_path="C:\\b\\backup.exe"), [r]) == []


def test_sigma_escapes_backslash_and_wildcards():
    # rule text '\\\\' (YAML single-quoted) is the Sigma value \\\\ = a UNC \\
    r = _rule({"selection": [[["CommandLine", ["contains"], ["\\\\\\\\"]]]]}, "selection")
    assert match_event(_proc("copy \\\\server\\share x"), [r]) == [r]
    assert match_event(_proc("copy C:\\one\\file x"), [r]) == []
    w = _rule({"selection": [[["CommandLine", [], ["*rundll32*,#1*"]]]]}, "selection")
    assert match_event(_proc("rundll32.exe x.dll,#1 arg"), [w]) == [w]
    lit = _rule({"selection": [[["CommandLine", ["contains"], ["a\\*b"]]]]}, "selection")
    assert match_event(_proc("x a*b y"), [lit]) == [lit] and match_event(_proc("x aXb y"), [lit]) == []


def test_windash_with_and_without_all():
    r = _rule({"selection": [[["CommandLine", ["contains", "windash"], [" -enc "]]]]}, "selection")
    for cmd in ("powershell -enc AAA", "powershell /enc AAA", "powershell \u2013enc AAA"):
        assert match_event(_proc(" " + cmd.split(" ", 1)[0] + " " + cmd.split(" ", 1)[1]), [r]) == [r]
    a = _rule({"selection": [[["CommandLine", ["all", "contains", "windash"], [" -a ", " -b "]]]]}, "selection")
    assert match_event(_proc("tool /a x /b y"), [a]) == [a]
    assert match_event(_proc("tool /a x"), [a]) == []


def test_regex_is_case_sensitive_unless_i():
    r = _rule({"selection": [[["CommandLine", ["re"], ["Invoke-[A-Z]"]]]]}, "selection")
    assert match_event(_proc("Invoke-Mimikatz"), [r]) == [r]
    assert match_event(_proc("invoke-mimikatz"), [r]) == []
    ri = _rule({"selection": [[["CommandLine", ["i", "re"], ["Invoke-[A-Z]"]]]]}, "selection")
    assert match_event(_proc("invoke-mimikatz"), [ri]) == [ri]


def test_condition_parser_precedence_and_errors():
    ast = parse_condition("a or b and not c", ["a", "b", "c"])
    assert ast == ("or", ("sel", "a"), ("and", ("sel", "b"), ("not", ("sel", "c"))))
    for bad in ("a and", "(a", "1 of x*", "a b", "near a"):
        with pytest.raises(ValueError):
            parse_condition(bad, ["a", "b"])


def test_only_process_creation_events_are_matched():
    r = _rule({"selection": [[["CommandLine", ["contains"], ["whoami"]]]]}, "selection")
    assert match_event(dict(_proc("whoami"), activity="open"), [r]) == []
    assert match_event(dict(_proc("whoami"), class_uid=3002), [r]) == []


def test_pack_loads_and_detector_emits_rule_family_by_level(monkeypatch):
    pack = sigma.load_pack()
    assert len(pack["rules"]) > 80 and pack["bad"] == 0          # Linux rules only (no Windows)
    assert {r["category"] for r in pack["rules"]} == {"process_creation", "auditd"}
    assert "DRL" in pack["meta"]["license"]
    hi = _rule({"selection": [[["CommandLine", ["contains"], ["whoami /priv"]]]]}, "selection")
    med = dict(_rule({"selection": [[["CommandLine", ["contains"], ["whoami"]]]]}, "selection",
                     level="medium", techniques=("T1033", "T1059.001")), id="r2")
    monkeypatch.setattr(sigma, "load_pack", lambda: {"rules": [hi, med], "meta": {}, "bad": 0})
    fs = agnostic.sigma_rule([_proc("whoami /priv"), _proc("whoami /priv")], {"first_scored_day": "2026-01-01"})
    fam = {f["evidence"]["rule"]: (f["family"], f["sub"], f["evidence"]["events"]) for f in fs}
    assert fam == {"r1": ("rule", "T1033", 2), "r2": ("sigma", "T1059.001", 2)}


def test_match_key_cache_is_exact():
    e1, e2 = _proc("whoami /priv"), _proc("whoami /priv", user="bob", line=9)
    assert sigma.match_key(e1) == sigma.match_key(e2)      # user / line are not rule-visible
    assert sigma.match_key(e1) != sigma.match_key(_proc("whoami /all"))

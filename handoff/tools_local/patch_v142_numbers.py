"""Final v14.2 numbers into the tool docs. Usage: python patch_v142_numbers.py <linux_hash>"""
import pathlib
import sys

NEW = "ead365d0c6c8a3e1c6a53fa1cb4537f0047ee323ccd9a36f8b0133461e25fe31"
OLD = "65916fb8272ae3781fd919c333838885f5f0ca6b7da37c67836ea71a79351713"
linux = sys.argv[1]
assert linux == NEW, f"Linux hash {linux} differs from Windows {NEW}: do not claim platform independence"


def edit(path, pairs):
    p = pathlib.Path(path)
    t = p.read_text(encoding="utf-8")
    for a, b, n in pairs:
        assert t.count(a) == n, (path, a[:60], t.count(a))
        t = t.replace(a, b)
    p.write_text(t, encoding="utf-8", newline="\n")


edit("INTEGRATION.md", [
    (OLD, NEW, 2),
    ("tests/             1211 tests;", "tests/             1306 tests;", 1),
    ("# 1211 tests, ~6 min", "# 1306 tests, ~8 min", 1),
])
edit("docs/STATE.md", [
    (f"Results hash (excl. wall clock), both runs: `{OLD}`.",
     f"Results hash (excl. wall clock), two Windows runs and one Linux / Python 3.13 run: `{NEW}`.", 1),
    ("Tests: 1211 pass.", "Tests: 1306 pass.", 1),
    ("| g. Full test suite passing | 1211 pass. |", "| g. Full test suite passing | 1306 pass. |", 1),
    ("| Efficiency | 77.1 |", "| Efficiency | 79.1 to 92.6 (wall-clock timing; varies with machine load, excluded from the hash) |", 1),
])
print("v14.2 numbers applied")

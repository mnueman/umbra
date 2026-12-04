"""Sigma export of the depth rule content: one rule per (tactic, sub),
deterministic ids, every exported regex compiles and still matches every
variant's own sample command line through the product's command-line
views (Sigma `re|i` = Python re, case-insensitive)."""
import re

from tools import export_sigma as X
from umbra_core.cmdline import cmdline_views
from umbra_core import depth4 as D


def test_one_rule_per_claimed_sub_and_deterministic():
    a, b = X.rules(), X.rules()
    assert [r["text"] for r in a] == [r["text"] for r in b]
    assert len(a) == sum(len(v) for v, _t in D.TACTIC_TABLES.values())
    assert len({r["file"] for r in a}) == len(a)


def test_every_sample_matches_its_exported_rule():
    for r in X.rules():
        rx = [re.compile(p, re.I) for p in r["regexes"]]
        for s in r["samples"]:
            assert any(x.search(v) for x in rx for v in cmdline_views(s)), (r["sub"], s)


def test_yaml_shape_and_no_em_dash():
    for r in X.rules():
        t = r["text"]
        assert t.startswith("title: ") and "\nlogsource:\n    category: process_creation\n" in t
        assert "CommandLine|re|i:" in t and "—" not in t

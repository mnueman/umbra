"""v14: every ATT&CK id the core can EMIT is live in v19.2.

Scans the source of every umbra_core module (AST): every string literal
that is exactly a technique or sub-technique id, or a "Tactic|Txxxx[.yyy]"
pair, outside docstrings, must not be revoked or deprecated in the pinned
ATT&CK v19.2 bundle (umbra_core.attack_ids). Comments are not literals and
docstrings are skipped, so prose that explains a revocation is fine.

Found by this audit (v14): the agnostic engine emitted T1562.001, T1562.004
and T1562.008, all revoked in v19.2 (successors T1685, T1686, T1685.002).
"""
import ast
import re
from pathlib import Path

from umbra_core.attack_ids import DEAD_IDS, REVOKED_BY

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "umbra_core"
HARNESS = ROOT / "umbra_val"
ID = re.compile(r"^T\d{4}(\.\d{3})?$")
PAIR = re.compile(r"^[A-Za-z ]+\|(T\d{4}(\.\d{3})?)$")
# Modules whose job is to NAME revoked ids (the denylist itself).
ALLOWED = {"attack_ids.py"}


def _docstring_nodes(tree):
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                out.add(id(body[0].value))
    return out


def emitted_ids(dirs=(CORE,)):
    found = []
    for f in sorted(p for d in dirs for p in d.glob("*.py")):
        if f.name in ALLOWED:
            continue
        tree = ast.parse(f.read_text(encoding="utf-8"))
        docs = _docstring_nodes(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                    and id(node) not in docs:
                v = node.value.strip()
                m = ID.match(v) or PAIR.match(v)
                if m:
                    tid = v if ID.match(v) else m.group(1)
                    found.append((f.name, node.lineno, tid))
    return found


def test_scan_is_not_vacuous():
    ids = emitted_ids()
    assert len(ids) > 200
    assert {f for f, _l, _t in ids} >= {"agnostic.py", "depth4.py", "exec_cred.py",
                                       "impair.py", "detectors.py", "perimeter.py"}


def test_no_core_literal_is_a_dead_attack_id():
    dead = [(f, line, t, REVOKED_BY.get(t)) for f, line, t in emitted_ids() if t in DEAD_IDS]
    assert not dead, dead


def test_no_harness_label_is_a_dead_attack_id():
    """Ground-truth labels must use live ids too, or a correct detection of
    a successor id would score as a miss (P-ATTACKIDS-2: 6 label rows in
    sources_synth.py carried T1562.x)."""
    dead = [(f, line, t, REVOKED_BY.get(t)) for f, line, t in emitted_ids((HARNESS,))
            if t in DEAD_IDS]
    assert not dead, dead

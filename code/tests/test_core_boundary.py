"""v14 core/harness boundary (PREREG-v14 P-SPLIT and P-LABELFREE).

umbra_core is the product. It must import nothing from the umbra_val
harness and must never read a generator ground-truth field.
"""
import ast
import pathlib
import subprocess
import sys

CORE = pathlib.Path(__file__).resolve().parent.parent / "umbra_core"
HARNESS_MODULES = {"generate", "validate", "scorecard", "run", "tune_range",
                   "determinism", "seed_robustness", "roundtrip",
                   "agnostic_eval", "sources_synth", "labels"}
# Generator ground truth. benign_change is NOT here on purpose: it is the
# reason a change system CLAIMS (attackers forge it), a legitimate input.
LABEL_FIELDS = {"known_bad", "attack_type", "injection", "evtx_tampered",
                "recon_deleted_pre_forward", "benign_tag", "campaign"}


def _core_files():
    files = sorted(CORE.rglob("*.py"))
    assert files, "umbra_core has no modules"
    return files


def test_core_imports_no_harness_module():
    bad = []
    for f in _core_files():
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name.split(".")[0] == "umbra_val":
                        bad.append(f"{f.name}:{node.lineno} import {a.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod.split(".")[0] == "umbra_val":
                    bad.append(f"{f.name}:{node.lineno} from {mod}")
                if node.level and mod.split(".")[0] in HARNESS_MODULES:
                    bad.append(f"{f.name}:{node.lineno} from .{mod}")
    assert not bad, bad


def test_importing_all_of_core_never_loads_the_harness():
    mods = sorted(f"umbra_core.{f.relative_to(CORE).with_suffix('').as_posix().replace('/', '.')}"
                  for f in _core_files() if f.name != "__init__.py")
    code = ("import sys, importlib\n"
            f"for m in {mods!r}: importlib.import_module(m)\n"
            "leaked = sorted(m for m in sys.modules if m.split('.')[0] == 'umbra_val')\n"
            "print(leaked); sys.exit(1 if leaked else 0)\n")
    out = subprocess.run([sys.executable, "-c", code], cwd=str(CORE.parent),
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr


def test_core_reads_no_ground_truth_label():
    bad = []
    for f in _core_files():
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in LABEL_FIELDS:
                bad.append(f"{f.name}:{node.lineno} .{node.attr}")
            if isinstance(node, ast.keyword) and node.arg in LABEL_FIELDS:
                bad.append(f"{f.name}:{node.lineno} {node.arg}=")
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "getattr" and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)
                    and node.args[1].value in LABEL_FIELDS):
                bad.append(f"{f.name}:{node.lineno} getattr(..., {node.args[1].value!r})")
    assert not bad, bad


def test_core_record_types_have_no_label_fields():
    import dataclasses
    from umbra_core.perimeter import PRec
    from umbra_core.records import DayRecord
    from umbra_core.risk import EntityCase
    for cls in (DayRecord, EntityCase, PRec):
        names = {f.name for f in dataclasses.fields(cls)}
        assert not (names & LABEL_FIELDS), (cls.__name__, names & LABEL_FIELDS)

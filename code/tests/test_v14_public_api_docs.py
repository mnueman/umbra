"""Deliverable (e): type hints and docstrings on the public API.

Every public (non-underscore) function, class and method defined in the
integration-facing modules has a docstring, and every function parameter
(except self/cls and *args/**kwargs) and every return is annotated."""
import importlib
import inspect

import pytest

MODULES = ("umbra_core.api", "umbra_core.schemas", "umbra_core.adapters",
           "umbra_core.response", "umbra_core.assemble", "umbra_core.cmdline",
           "umbra_core.pipeline")


def _public_callables():
    out = []
    for name in MODULES:
        mod = importlib.import_module(name)
        for attr, obj in sorted(vars(mod).items()):
            if attr.startswith("_") or getattr(obj, "__module__", None) != name:
                continue
            if inspect.isfunction(obj):
                out.append((f"{name}.{attr}", obj, False))
            elif inspect.isclass(obj):
                out.append((f"{name}.{attr}", obj, True))
                for m_name, m in sorted(vars(obj).items()):
                    if not m_name.startswith("_") and inspect.isfunction(m):
                        out.append((f"{name}.{attr}.{m_name}", m, False))
    return out


ITEMS = _public_callables()


def test_not_vacuous():
    assert len(ITEMS) > 40


@pytest.mark.parametrize("item", ITEMS, ids=lambda i: i[0])
def test_has_docstring(item):
    qual, obj, _is_class = item
    assert inspect.getdoc(obj), f"{qual} has no docstring"


@pytest.mark.parametrize("item", [i for i in ITEMS if not i[2]], ids=lambda i: i[0])
def test_function_is_annotated(item):
    qual, fn, _ = item
    sig = inspect.signature(fn)
    missing = [p.name for p in sig.parameters.values()
               if p.name not in ("self", "cls")
               and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)
               and p.annotation is inspect.Parameter.empty]
    assert not missing, f"{qual}: unannotated parameters {missing}"
    assert sig.return_annotation is not inspect.Signature.empty, f"{qual}: no return annotation"

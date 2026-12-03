"""Umbra validation harness (the test dummy around umbra_core).

The product is umbra_core. This package holds the synthetic worlds,
measurement, scorecard and run entry point. For compatibility with every
existing test and tool, the pure core modules are aliased under their old
umbra_val names: umbra_val.config IS umbra_core.config (same module
object). Modules with a harness half (features, detectors, risk,
quarantine, logging_channel, signals, exec_cred, impair, cov1517,
perimeter) are real harness modules that re-export the core and add
label plumbing or world builders.
"""
import importlib as _il
import sys as _sys

_ALIASED = ("config", "records", "attack_ids", "coverage_maps", "lsass_tool",
            "multiday", "catseq", "triage", "soar", "source_map", "ocsf",
            "infer", "agnostic", "stream")
for _name in _ALIASED:
    _mod = _il.import_module(f"umbra_core.{_name}")
    _sys.modules[f"{__name__}.{_name}"] = _mod
    globals()[_name] = _mod
del _name, _mod

"""REAL-1 finding: a source with no baseline days (a new source, a short
capture) crashed api.detect_events (IsolationForest fit on an empty array).
It must run: rule detectors fire, no multivariate model."""
from umbra_core import api


def test_single_day_source_without_baseline_does_not_crash():
    ev = [{"class_uid": 1007, "source_format": "win_json", "line": i, "user": "alice", "day": "2026-12-01",
           "activity": "launch", "host": "ws01", "process": "cmd.exe",
           "cmd": "cmd.exe /c whoami /all"} for i in range(5)]
    out = api.detect_events(ev, "2026-10-26", {})
    assert out.manifest is not None and isinstance(out.findings, tuple)

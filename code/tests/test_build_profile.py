"""One codebase, two deliverables: the tool profile is the platform tree
minus platform-only paths, and imports no platform code."""
from pathlib import Path

from tools import build_profile as B


def test_tool_profile_is_a_strict_subset_and_self_contained():
    tool, plat = B.files("tool"), B.files("platform")
    assert set(tool) < set(plat)
    assert not any(f.startswith(B.PLATFORM_ONLY) for f in tool)
    assert "code/umbra_core/alerting.py" in tool and "code/umbra_core/api.py" in tool
    assert any(f.startswith("code/umbra_platform/") for f in plat)
    assert B.check_tool_self_contained(tool) == []


def test_builds_are_deterministic(tmp_path):
    a = B.build("tool", tmp_path / "a.zip")
    b = B.build("tool", tmp_path / "b.zip")
    assert a["sha256"] == b["sha256"] and a["files"] == b["files"]

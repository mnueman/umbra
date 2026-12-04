"""Moses (Dec 4 2026): test/run logs and anything derived from real attack
recordings must never be pushed (public repository). This fails if such a
file is tracked by git. Product sample fixtures (umbra_core/samples) are
synthetic and allowed."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_PREFIX = ("handoff/runs/", "runs/", "realdata/", "code/realdata/otrf/")
FORBIDDEN_SUFFIX = (".log.txt", ".evtx", ".pcap", ".pcapng")
FORBIDDEN_NAME = ("real1_baseline_result.json",)
ARCHIVES = (".zip", ".tar.gz", ".tgz", ".7z")


def test_no_logs_or_real_attack_data_tracked():
    files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\n")
    bad = [f for f in files if f and (f.startswith(FORBIDDEN_PREFIX) or f.endswith(FORBIDDEN_SUFFIX + ARCHIVES)
                                      or f.rsplit("/", 1)[-1] in FORBIDDEN_NAME)]
    assert bad == []

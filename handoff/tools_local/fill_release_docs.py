"""Fill INTEGRATION.md and docs/STATE.md placeholders from the final run
records, so every published number is read from a measurement.
usage: python fill_release_docs.py <repo_root> <results_run1.json> <results_run2.json>
       <tests.log> <limits_section.md> <platform_sentence> <run_minutes>"""
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
r1, r2 = json.load(open(sys.argv[2])), json.load(open(sys.argv[3]))
tests_log = Path(sys.argv[4]).read_text(encoding="utf-8", errors="replace")
limits = Path(sys.argv[5]).read_text(encoding="utf-8")
platform, run_min = sys.argv[6], sys.argv[7]

h1, h2 = r1["results_hash_excl_wallclock"], r2["results_hash_excl_wallclock"]
assert h1 == h2, f"release runs disagree: {h1} vs {h2}"
m = re.search(r"(\d+) passed(?:, (\d+) failed)?", tests_log)
assert m and not m.group(2), "test suite not fully green"
n_tests = m.group(1)
cats = r1["scorecard"]["categories"]
score = lambda v: v["score"] if isinstance(v, dict) else v  # noqa: E731
lo = min(score(v) for k, v in cats.items() if k != "Efficiency")
weakest = sorted(k for k, v in cats.items() if k != "Efficiency" and score(v) == lo)
table = "| Category | Score |\n|---|---|\n" + "\n".join(
    f"| {k} | {score(v)} |" for k, v in cats.items()) + \
    f"\n| **Overall** | **{r1['scorecard'].get('overall', lo)}** |"

fills = {"{{RESULTS_HASH}}": h1, "{{N_TESTS}}": n_tests, "{{RUN_MIN}}": run_min,
         "{{MEASURED_LIMITS}}": limits.strip(), "{{PLATFORM_RESULT}}": platform,
         "{{SCORECARD_TABLE}}": table, "{{WEAKEST}}": ", ".join(weakest) + f" ({lo})"}
for rel in ("INTEGRATION.md", "docs/STATE.md"):
    p = root / rel
    s = p.read_text(encoding="utf-8")
    for k, v in fills.items():
        s = s.replace(k, v)
    left = sorted(set(re.findall(r"\{\{[A-Z_]+\}\}", s)))
    assert not left, (rel, left)
    p.write_text(s, encoding="utf-8", newline="\n")
    print(rel, "filled")
print("hash", h1, "tests", n_tests, "weakest", weakest, lo)

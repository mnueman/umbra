"""PREREG-PLATFORM-P0 measurement: the generic core with the security
perimeter pack vs the tool's perimeter engine. From code/:
    python tools/platform_p0_parity.py <out.json>
"""
import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from umbra_core import perimeter as P  # noqa: E402
from umbra_platform.core import engine  # noqa: E402
from umbra_platform.packs.security import perimeter as SP  # noqa: E402
from umbra_val.perimeter import generate_perimeter  # noqa: E402

FIELDS = ("detector_id", "family", "channel", "tactic", "sub", "pct", "weight", "day", "key", "raw")


def tool_view(fs):
    return {k: [tuple(getattr(f, a) for a in FIELDS) for f in v] for k, v in fs.items()}


def core_view(fs):
    return {k: [(f.detector_id, f.family, f.channel, f.group, f.label, f.pct, f.weight, f.day, f.key, f.raw)
                for f in v] for k, v in fs.items()}


def main(out):
    pk = SP.pack()
    res = {"prereg": "PREREG-PLATFORM-P0.md", "worlds": []}
    for seed in (20261130, 20261201, 20261202, 20261203, 20261131):
        w = generate_perimeter(seed)
        tf = P.score_findings(w)
        tc = P.build_cases(w, tf)
        tv = [P.explain(c, w, None) for c in tc]
        r = engine.run(pk, SP.prepare(w))
        a, b = tool_view(tf), core_view(r["findings"])
        diff_keys = sorted(set(a) ^ set(b))
        diff_lists = sum(1 for k in set(a) & set(b) if a[k] != b[k])
        row = {"seed": seed, "findings_keys": len(a), "finding_key_diffs": len(diff_keys),
               "finding_list_diffs": diff_lists, "cases_tool": len(tc), "cases_core": len(r["cases"]),
               "cases_equal": tc == r["cases"], "verdicts_equal": tv == r["verdicts"],
               "keys_in_same_order": list(a) == list(b)}
        row["pass"] = (not diff_keys and not diff_lists and row["cases_equal"] and row["verdicts_equal"]
                       and row["keys_in_same_order"])
        res["worlds"].append(row)
        print(json.dumps(row), flush=True)
    res["all_pass"] = all(x["pass"] for x in res["worlds"])
    Path(out).write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("all_pass", res["all_pass"])


if __name__ == "__main__":
    main(sys.argv[1])

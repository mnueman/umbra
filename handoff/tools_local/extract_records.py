"""One-shot refactor: move DayRecord + CATEGORIES from umbra_val/generate.py to
umbra_core/records.py, keeping ground-truth fields in a harness subclass."""
import re, sys, pathlib
root = pathlib.Path(sys.argv[1])
gen_p = root / "umbra_val" / "generate.py"
src = gen_p.read_text(encoding="utf-8").split("\n")
# DayRecord block: from '@dataclass' line preceding 'class DayRecord:' to end of key()
ci = next(i for i, l in enumerate(src) if l.startswith("class DayRecord:"))
start = ci - 1
assert src[start] == "@dataclass", src[start]
ki = next(i for i in range(ci, len(src)) if "def key(self) -> str:" in src[i])
end = ki + 2  # 'return ...' line inclusive
assert src[end - 1].strip().startswith("return f\"{self.user_id}:{self.day}\""), src[end-1]
block = src[start:end]
LABELS = ["known_bad", "attack_type", "injection", "evtx_tampered",
          "recon_deleted_pre_forward", "fwd_lag_s"]
core, label_lines = [], []
pending_comments = []
for l in block:
    m = re.match(r"\s+([a-z_0-9]+): ", l)
    if l.strip().startswith("#"):
        pending_comments.append(l); continue
    if m and m.group(1) in LABELS:
        # comments directly above a label field travel with it, unless they
        # also describe a following core field (the v4 reconciliation header)
        label_lines += pending_comments + [l]; pending_comments = []; continue
    core += pending_comments + [l]; pending_comments = []
core += pending_comments
# the v4 recon header comment was attached to evtx_tampered? fix: keep any
# comment mentioning 'reconciliation fields' in core
fix = [l for l in label_lines if "cross-source reconciliation fields" in l]
for l in fix:
    label_lines.remove(l)
    idx = next(i for i, c in enumerate(core) if "fwd_log_events" in c)
    core.insert(idx, l)
ci2 = next(i for i, l in enumerate(src) if l.startswith("CATEGORIES = ["))
ce2 = next(i for i in range(ci2, len(src)) if src[i].rstrip().endswith("]"))
cats = src[ci2 - 1:ce2 + 1]  # include the comment line above
header = '''"""Core record types (umbra_core).

DayRecord is the per (entity, day) feature record every endpoint detector
reads. It holds telemetry aggregates and enrichment context only (asset
criticality, privilege, change-ticket and approved-tool registry lookups,
threat-intel hits, and the benign reason a change system CLAIMS, which an
attacker can forge). It holds no ground-truth label: labels live in the
harness subclass umbra_val.generate.DayRecord, and a static test asserts no
core module reads them. Production builds DayRecords from OCSF events with
umbra_core.ocsf.aggregate.
"""
from __future__ import annotations

from dataclasses import dataclass, field

'''
out = header + "\n".join(cats) + "\n\n\n" + "\n".join(core) + "\n"
(root / "umbra_core" / "records.py").write_text(out, encoding="utf-8", newline="\n")
sub = ['@dataclass', 'class DayRecord(_CoreDayRecord):',
       '    """Harness DayRecord: the core record plus generator ground truth.',
       '    Only the harness reads these fields (static test in',
       '    tests/test_core_boundary.py)."""'] + label_lines
new = src[:start] + sub + src[end:]
txt = "\n".join(new)
# replace CATEGORIES definition with import
txt = txt.replace("\n".join(cats) + "\n", "", 1)
txt = txt.replace("from dataclasses import", "from umbra_core.records import CATEGORIES, DayRecord as _CoreDayRecord\nfrom dataclasses import", 1)
gen_p.write_text(txt, encoding="utf-8", newline="\n")
print("core fields lines", len(core), "label lines", len(label_lines))
print("\n".join(label_lines))

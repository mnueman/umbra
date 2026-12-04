"""Cut umbra_core/<mod>.py at the first top-level def named <cut>; the tail
moves to umbra_val/<mod>.py, which re-exports the core module first."""
import sys, pathlib
root, mod, cut = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
core_p = root / "umbra_core" / f"{mod}.py"
lines = core_p.read_text(encoding="utf-8").split("\n")
i = next(n for n, l in enumerate(lines) if l.startswith(f"def {cut}("))
# keep decorators/comments directly attached above the def with the tail
while i > 0 and (lines[i-1].startswith("#") or lines[i-1].startswith("@")):
    i -= 1
head, tail = lines[:i], lines[i:]
while head and head[-1].strip() == "":
    head.pop()
core_p.write_text("\n".join(head) + "\n", encoding="utf-8", newline="\n")
hdr = f'''"""Harness half of {mod}: synthetic world builders, twin tests and
measurement for the {mod} detection content. The detection content itself
(variants, frozen patterns, match functions) lives in umbra_core.{mod} and is
re-exported here so existing harness imports keep working."""
from umbra_core import {mod} as _core

globals().update({{k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))}})


'''
(root / "umbra_val" / f"{mod}.py").write_text(hdr + "\n".join(tail), encoding="utf-8", newline="\n")
print(mod, "core lines", len(head), "harness lines", len(tail))

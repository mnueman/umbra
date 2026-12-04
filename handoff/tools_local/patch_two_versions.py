import pathlib
p = pathlib.Path("docs/PLATFORM-ARCHITECTURE.md")
t = p.read_text(encoding="utf-8")
s = t.index("## 8. One repository or two")
e = t.index("## 9. What stays with your environment")
new8 = """## 8. Two versions: the tool and the platform

Decided (Moses, Dec 4 2026): two deliverables, kept deliberately separate.

- Umbra Tool is today's self-contained package (v14.x): logs in, the
  fifteen security agents run, cases out. It ships on its own and keeps
  its shape.
- Umbra Platform is a separate deliverable (v0.x) built from the tool's
  core: core plus packs, the command line and the MCP server. Its security
  pack is ported from the tool, not rewritten.

The link between them is a test, not shared code: on the tool's synthetic
worlds the platform's security pack must reproduce the tool's validation
hash byte for byte, so both give identical answers on the same input and a
fix in one is checked against the other before release. Open: whether the
platform lives in its own repository or a sibling folder, and who keeps
the two in step.

"""
t = t[:s] + new8 + t[e:]
old = "1. One repo with packages (recommended) or a separate platform repo."
assert t.count(old) == 1
t = t.replace(old, "1. Settled: two versions (tool and platform). Open: own repository or a\n   sibling folder, and who keeps the two in step.")
old = "| P0 | Carve the core / pack boundary; security becomes pack 1 | today's validation hash byte-identical; full suite green |"
assert t.count(old) == 1
t = t.replace(old, "| P0 | Start the platform from a copy of the tool; carve the core / pack boundary; security becomes pack 1 | the platform's security pack reproduces the tool's validation hash byte for byte; full suite green |")
p.write_text(t, encoding="utf-8", newline="\n")
print("ok")

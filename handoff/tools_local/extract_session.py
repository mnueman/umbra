"""Extract the Claude Code session into readable hand-off files.
usage: python extract_session.py <session.jsonl> <subagents_dir> <out_dir>
Writes:
  <out>/SESSION-HISTORY.md          every user message verbatim + every assistant reply (text),
                                    with one line per tool call (tool name + description)
  <out>/research/<n>-<slug>.md      each subagent's task (prompt) and its final report, verbatim
"""
import json
import pathlib
import re
import sys

src, subdir, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
out.mkdir(parents=True, exist_ok=True)
(out / "research").mkdir(exist_ok=True)

SYS = re.compile(r"<system-reminder>.*?</system-reminder>", re.S)
MIDTURN = re.compile(r"The user sent a new message while you were working:\s*(.*?)\s*This is how Claude Code surfaces", re.S)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def scrub(s: str) -> str:
    """Public repo: no email addresses (Anthropic's noreply kept)."""
    return EMAIL.sub(lambda m: m.group(0) if m.group(0).endswith("@anthropic.com") else "[email removed]", s)


def all_text(content) -> str:
    """Every string inside a message, tool results included (for mid-turn messages)."""
    if isinstance(content, str):
        return content
    out = []
    for b in content or []:
        if isinstance(b, dict):
            for k in ("text", "content"):
                v = b.get(k)
                if isinstance(v, str):
                    out.append(v)
                elif isinstance(v, list):
                    out.append(all_text(v))
    return "\n".join(out)


def text_of(content):
    if isinstance(content, str):
        return content
    parts = []
    for b in content or []:
        if isinstance(b, dict) and b.get("type") == "text":
            parts.append(b.get("text", ""))
    return "\n".join(parts)


lines = ["# Session history (Umbra, Claude Opus 5.5, Dec 3-4 2026)", "",
         "Every message the user sent (verbatim, system reminders removed) and every reply the",
         "assistant wrote, in order. Tool calls appear as one line each (tool + description);",
         "their outputs are in the raw transcript (handoff/session/). The first part of the",
         "session was compacted once; the compaction summary appears where it happened.", ""]
n_user = n_asst = 0
seen_mid = set()
for raw in src.open(encoding="utf-8"):
    try:
        d = json.loads(raw)
    except ValueError:
        continue
    t = d.get("type")
    ts = (d.get("timestamp") or "")[:19].replace("T", " ")
    msg = d.get("message") or {}
    if t == "attachment":
        rendered = d.get("rendered") or []
        blob = "\n".join(str(x.get("content", "")) for x in rendered if isinstance(x, dict))
        for m in MIDTURN.finditer(blob):
            body = m.group(1).strip()
            if body and body not in seen_mid:
                seen_mid.add(body)
                lines += [f"## USER, sent mid-task ({ts})", "", scrub(body), ""]
                n_user += 1
        continue
    if t == "user":
        content = msg.get("content")
        if isinstance(content, list) and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in content):
            continue
        txt = SYS.sub("", text_of(content)).strip()
        if not txt or txt.startswith("<task-notification>") or "[SYSTEM NOTIFICATION" in txt[:200]:
            continue
        label = "COMPACTION SUMMARY (context carried over)" if d.get("isCompactSummary") else "USER"
        lines += [f"## {label} ({ts})", "", scrub(txt), ""]
        n_user += 1
    elif t == "assistant":
        content = msg.get("content") or []
        chunk = []
        for b in content if isinstance(content, list) else []:
            if b.get("type") == "text" and b.get("text", "").strip():
                chunk.append(scrub(b["text"].strip()))
            elif b.get("type") == "tool_use":
                inp = b.get("input") or {}
                desc = inp.get("description") or inp.get("file_path") or inp.get("skill") or inp.get("query") or ""
                chunk.append(f"> tool: {b.get('name')} :: {str(desc)[:160]}")
        if chunk:
            lines += [f"### assistant ({ts})", ""] + chunk + [""]
            n_asst += 1
(out / "SESSION-HISTORY.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

reports = []
for i, f in enumerate(sorted(subdir.glob("agent-*.jsonl")), 1):
    meta = {}
    mf = f.with_suffix(".meta.json")
    if mf.exists():
        try:
            meta = json.loads(mf.read_text(encoding="utf-8"))
        except ValueError:
            meta = {}
    prompt, final = "", ""
    for raw in f.open(encoding="utf-8"):
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        msg = d.get("message") or {}
        if d.get("type") == "user" and not prompt:
            prompt = SYS.sub("", text_of(msg.get("content"))).strip()
        if d.get("type") == "assistant":
            txt = text_of(msg.get("content")).strip()
            if txt:
                final = txt
            for b in msg.get("content") or []:
                if isinstance(b, dict) and b.get("type") == "tool_use" and b.get("name") == "SubagentHandback":
                    final = str((b.get("input") or {}).get("message", "")).strip() or final
    desc = str(meta.get("description") or meta.get("agentType") or f.stem)
    slug = re.sub(r"[^a-z0-9]+", "-", desc.lower()).strip("-")[:60] or f.stem
    name = f"{i:02d}-{slug}.md"
    (out / "research" / name).write_text(
        f"# Subagent: {desc}\n\nSource: {f.name}\n\n## Task given to the subagent (verbatim)\n\n{scrub(prompt)}\n\n"
        f"## Final report (verbatim)\n\n{scrub(final) or '(no report: the subagent was stopped before reporting)'}\n",
        encoding="utf-8", newline="\n")
    reports.append((name, desc, len(final)))
idx = ["# Subagent reports", "", "Each file: the exact task given and the subagent's final report, verbatim.", "",
       "| File | Task | Report length (chars) |", "|---|---|---|"]
idx += [f"| {n} | {d} | {L} |" for n, d, L in reports]
(out / "research" / "README.md").write_text("\n".join(idx) + "\n", encoding="utf-8", newline="\n")
print("user messages", n_user, "assistant turns", n_asst, "subagent reports", len(reports))
for r in reports:
    print(" ", r)

# handoff/: everything from the Windows session that is not product code

Built Dec 4 2026 when the work moved from Moses's Windows machine to a Mac.
Start with `../RESUME-HERE.md`; this folder is the supporting evidence.

| Path | What it is |
|---|---|
| `SESSION-HISTORY.md` | The whole working session as text: all 29 messages Moses sent (verbatim, including the 8 sent mid-task, such as the long platform / SRE brief), every reply Claude wrote, one line per tool call (tool + what it did), and the compaction summary where the session was compacted. Read this for any "why did we decide X" question. |
| `research/` | The 11 subagent tasks and their final reports, verbatim: SRE anomaly catalogue (with sources), MCP server design (spec revision 2026-07-28, SDK, security), perimeter feature inventory, DayRecord field inventory, ATT&CK v19 sub-technique lists, and the depth-content variant tables (Discovery, Lateral Movement, Collection, Impact, C2, Credential Access; the Credential Access drafter was stopped by a safety classifier and not retried). |
| `tools_local/` | The 84 helper scripts that lived outside git on the Windows machine: doc patchers, packaging (`package_release.sh`, `package_v142.sh`), the depth4 generator and drafts (`build_depth4.py`, `depth4_core_template.py`), world-shape checks, the session extractor that built this folder (`extract_session.py`), and the draft release documents. Their effects are already committed; keep them as reference. Paths inside are Windows paths (`C:/Users/...`, `/c/Users/...`). |
| `runs/` | Every validation log and result JSON from the session (v13 reproduction, v14 to v14.3 release runs, P-PERIMWIRE trials, crawler benchmark trials, reliability pack dev/test runs, limits tables), plus `v13_reproduction/` (results.json and ui_data.json from re-running the v13 hand-off as received). Use them to compare against your own runs on the Mac. |

Not included on purpose (the repository is PUBLIC): the raw Claude Code
transcript (it contains account details and unrelated personal context),
Claude's memory files, the virtual environments, and the release zips (all
rebuildable from git; see RESUME-HERE.md section 6.6).

Note: never put anything private, any employer data, or any real logs into
this repository. It is public.

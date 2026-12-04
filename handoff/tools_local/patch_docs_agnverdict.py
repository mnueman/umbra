import pathlib


def sub(path, old, new):
    p = pathlib.Path(path)
    t = p.read_text(encoding="utf-8")
    assert t.count(old) == 1, (path, old[:70], t.count(old))
    p.write_text(t.replace(old, new), encoding="utf-8", newline="\n")


sub("docs/STATE.md",
    "- Agnostic-engine cases carry no triage verdict yet (endpoint cases do).\n", "")
sub("docs/STATE.md",
    "10. `detect_events([])` used to crash inside the isolation forest; an\n   input with no endpoint records now skips that engine.",
    "10. Three crashes on realistic input fixed: `detect_events([])`; an input\n"
    "   whose records all sit in the baseline window (a newly onboarded\n"
    "   source); an input with no baseline-window record at all.\n"
    "11. Every case from every engine now carries a code verdict. Agnostic\n"
    "   cases use a fixed decision table (P-AGNVERDICT): on the agnostic\n"
    "   evaluation, 5 of 5 \"malicious\" verdicts sit on labelled attacks, no\n"
    "   attack is benign_explained, 43 API cases all valid.")
sub("INTEGRATION.md",
    "* `VerdictV1`: code verdict + rubric + the LLM completion record.",
    "* `VerdictV1`: code verdict + rubric + the LLM completion record. Every\n"
    "  case of every engine carries one: endpoint cases from the triage\n"
    "  decision table, perimeter cases from `perimeter.explain`, agnostic\n"
    "  cases from `agnostic.verdict` (benign_explained only from a change\n"
    "  ticket on that host and day; malicious when a frozen rule is\n"
    "  corroborated by a second family; suspicious for a rule alone or 3+\n"
    "  families; needs_human otherwise). On the agnostic evaluation the 5\n"
    "  malicious verdicts all sat on labelled attacks. Auto-clear is off\n"
    "  everywhere: no verdict closes a case.")
p = pathlib.Path("HANDOFF-NOTES.md")
t = p.read_text(encoding="utf-8")
assert t.count("3. Triage verdicts for agnostic-engine cases.") == 1
t = t.replace("3. Triage verdicts for agnostic-engine cases.",
              "3. DONE in v14.1 (below): triage verdicts for agnostic-engine cases.")
t += """
## v14.1: a code verdict on every agnostic case (P-AGNVERDICT, ADDENDUM-12 sha256 465d4894...)

Decision table fixed before implementation (agnostic.verdict): change
ticket on (host, day) -> benign_explained; rule + 2 families -> malicious;
rule -> suspicious; 3 families -> suspicious; else needs_human. Auto-clear
disabled.

Measurement (tools/agnostic_verdict_eval.py, code/tools/agnostic_verdict_result.json):
- First run: criterion 1 reported FAIL with 0 cases measured. The tool
  called detect_events with base date 2026-11-02, so the evaluation
  sources (days 16-33 from it) had no day in the API's scored window; the
  tool refused to pass on nothing. Fixed the tool (a Monday base date whose
  scored window covers the sources' test days), not the criterion.
- That exposed two endpoint-engine crashes a newly onboarded source hits:
  (a) every record in the baseline window: multi_raw_batch on an empty
  batch (numpy broadcast error); (b) no baseline-window record at all:
  Baselines.peer_z KeyError. Fixed: an empty batch scores nothing; no
  baseline means z 0.0 (no reference, no deviation), as the seasonal
  cold-start rule already did. Both change behaviour only on empty input.
- Result: criterion 1 PASS (43 agnostic API cases, all valid, auto-clear
  disabled); criterion 2 PASS (0 attack cases benign). Reported verdict by
  truth over the evaluation's 42 cases: malicious 5 attack / 0 other;
  suspicious 15 / 4; needs_human 12 / 6. Criterion 3 (validation hash
  unchanged) is checked by the release runs.
"""
p.write_text(t, encoding="utf-8", newline="\n")
print("ok")

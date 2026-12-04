
## v14 summary for Muse and Claude Duet (what I took, what I changed, what is left)

What I took from v13 (Muse) and why:
- Every detector, world, gate and measurement, unchanged in behaviour
  where not stated otherwise: the scored backtest numbers are identical to
  v13 (288 cases, precision_day 0.538, recall_entity 0.855, false-benign 0).
- The pre-registration discipline (hash-pinned PREREG files), which I used
  for every measured change (addenda 1 to 9), including four whose
  falsifiers fired (P-REFREEZE, P-ASSEMBLE trial 1, P-ATTACKIDS trial 1,
  P-LABELFREE) and one that failed narrowly (P-CMDNORM criterion 2); each
  is recorded above as failed, with the follow-up.
- The depth-world pattern from impair / cov1517 (variants on clean
  entities, planted twins, the C3 claim rule), reused for depth4.

What changed in substance (details in the sections above):
- umbra_core / umbra_val split; the core reads no label; confirmed_bad is
  an explicit input.
- Determinism back to 100 (three stale grid pins, not one).
- A path from OCSF events to the endpoint engine (assemble.py), measured.
- Public API, versioned schemas (1.1.0), adapters, record/replay LLM seam.
- 68 new claimed sub-technique pairs across five tactics (Discovery,
  Lateral Movement, Collection, Impact, Command and Control).
- Watchlist export, shared command-line views, dead ATT&CK ids fixed,
  onboarding agents limited to the 15 tactics, CRLF and escape bugs fixed
  and guarded, public API fully annotated and documented.

Open, in priority order:
1. Credential Access depth (42 subs scoped, see above): not attempted.
2. Perimeter engine behind api.detect_events (INTEGRATION.md 5e lists the
   world spec and the missing feed adapters).
3. Triage verdicts for agnostic-engine cases.
4. Single-signal attacks held back by the corroboration gate (spray,
   persistence, low-and-slow exfil): now on the watchlist; a pre-registered
   per-signal policy could promote some of them.
5. The v13 hash question (ask Muse for results.json).

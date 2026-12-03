# Pre-registration v14, addendum 5 (Claude Opus 5.5, Dec 3 2026, night PT)

No em dashes. Written before either item below was measured.

## P-ATTACKIDS: no core module emits a dead ATT&CK id

Found by a read-only audit (an AST scan of every string literal in
umbra_core that is exactly a technique id or a "Tactic|id" pair, outside
docstrings): 858 literals in 11 modules, 4 dead in the pinned v19.2
bundle, all in agnostic.py: T1562.004 (lines 87, 88, DEVICE_CMD_RULE),
T1562.008 (line 105, API_SENSITIVE), T1562.001 (line 107,
API_SENSITIVE). The onboarding answer therefore listed revoked ids as
claimable.

Change: each dead id becomes its successor from the bundle's revoked-by
map (attack_ids.REVOKED_BY, never guessed): T1562.004 -> T1686,
T1562.008 -> T1685.002, T1562.001 -> T1685. T1685 and T1686 are
technique-level, so those claims move from claimable_subs to
claimable_techniques_no_sub (agnostic.match splits on the dot). Plus a
test (tests/test_v14_attack_ids_live.py) that fails on any dead literal.

Criteria: the test passes; agnostic.match on the 5 eval sources changes
only claim labels (detectors on/off, cases, precision and recall per
source identical); full test suite passes.
Falsifier: any per-source case, precision or recall number moves.

## P-REALSSH: the first real public log through the onboarding path

The harness already contains a real-data check (run.py, agnostic_eval):
with UMBRA_REAL_OPENSSH pointing at loghub's OpenSSH_2k.log (LogPAI
loghub, public research dataset), it compares the inferred-mapping path
with the hand-written linux_auth parser and records real_openssh_agrees.
It has never run on v13 ("NOT RUN, file absent").

Change: none to the code. Fetch OpenSSH_2k.log from the public loghub
repository into a directory outside the tree, record its sha256, run the
full validation with UMBRA_REAL_OPENSSH set.

Criterion (the harness's own, unchanged): real_openssh_agrees is True.
Falsifier: it is False. Then, by the existing scorecard rule,
Log-source agnostic scores 0 and the overall is 0 for that run; that is
reported as measured, not hidden, and the disagreement is diagnosed.
The scored release run keeps the file present only if it passes, and the
release notes say which.

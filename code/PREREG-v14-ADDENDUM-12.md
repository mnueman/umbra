# Pre-registration v14, addendum 12 (Claude Opus 5.5, Dec 4 2026, early AM PT)

No em dashes. Written before any measurement of the change below.

## P-AGNVERDICT: a code verdict on every agnostic-engine case

Open item since v14: endpoint cases carry a code verdict (triage decision
table) and, since v14.1, perimeter cases carry perimeter.explain's; agnostic
cases ship verdict=None, so an analyst gets no ordering inside that queue.

Change: umbra_core/agnostic.verdict(case, change_tickets, day_index) with
this decision table, fixed here, evaluated in order:
1. benign_explained, reason "change_ticket": the case entity is a host
   ("host:X", or a bare name) and (X, day_index) is in the change_tickets
   registry (the same {(host, day)} set the endpoint triage reads).
   Registry-bound only; auto-clear stays disabled, so the case is never
   closed by code.
2. malicious, reason "rule_corroborated": anchor is "rule" (a frozen
   known-bad rule fired) and the case has 2 or more families.
3. suspicious, reason "rule_anchor": anchor is "rule".
4. suspicious, reason "three_families": 3 or more families.
5. needs_human, reason "corroborated": everything else.
confidence "high" for 1 and 2, "medium" otherwise; residual_risk = the
case risk (nothing lowers a score); auto_clear "disabled".
api.detect_events attaches it as VerdictV1 and passes the verdict to
propose_actions (playbook P0, as today).

Criteria:
1. Every agnostic case detect_events returns carries a VerdictV1 that
   passes schemas.validate_case, with auto_clear "disabled".
2. On the agnostic evaluation (umbra_val.agnostic_eval.evaluate_all, seed
   20261205; labels read only by the measurement), no case on a labelled
   attack entity-day is benign_explained. (The evaluation carries no
   change tickets, so this holds by construction there; a unit test shows
   that a ticket DOES explain a case, which is the known cost of any
   registry-bound explanation and is why auto-clear stays off.)
3. The full validation results hash is unchanged (verdicts are output
   only; no score, gate or case set reads them).

Reported, no target (I state no expected value): the verdict by truth
table over every case of the evaluation, and the share of "malicious"
verdicts that sit on labelled attack entity-days.

Falsifier: 1 or 3 fails (2 cannot fail without tickets). Then the change
is reverted.

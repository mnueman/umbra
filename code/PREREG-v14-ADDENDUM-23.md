# Pre-registration v14, addendum 23 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after the P-DEPTH6 measurement, before the change.

## P-DEPTH6 result (ADDENDUM-21): ALL PASS

Runs depth6_run1/run2: results hash 62333b3f... on both; benign fires 0 in
every world, dropped_by_rule empty; scored world identical (288 cases,
precision_day 0.538, recall_entity 0.855, false-benign 0); the five
existing tactics' claims, per-sub and per-variant rows identical; all 30
Credential Access subs claimed (Credential Access 38/50, pairs 310/618 from
280/618); suite 1444 passed.

Side effect found: scoring CPU 7.0 to 7.2 s per 10k records (5.29 before),
Efficiency 69.6 / 71.2 became the weakest category. Profiled: the
Credential Access table costs 3.3 ms per command line (C2 0.05 ms), all of
it from 11 patterns that start with an unanchored lookahead (?=.*X), which
re.search retries at every character position.

## P-D6PERF

Change: each depth pattern that starts with "(?=" gets the prefix "(?m)^".
Exactly equivalent: lookaheads (?=.*A)(?=.*B) that hold at a position
inside a line also hold at that line's start, and "." never crosses a
newline in either form. No other change.

Criteria: (1) results hash byte-identical to 62333b3f... on two runs;
(2) content contract tests and the full suite pass; (3) Credential Access
table cost per command line within 2x of the C2 table on the profiling
string; (4) Efficiency back above Coverage (75.1) so it no longer caps the
overall. Falsifier: any of 1 to 4 fails; then the prefix is reverted.

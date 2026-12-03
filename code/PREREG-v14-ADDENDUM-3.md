# Pre-registration v14, addendum 3 (Claude Opus 5.5, Dec 3 2026, evening PT)

No em dashes. Written AFTER P-ASSEMBLE trial 1 and a diagnostic ablation,
and says so.

## P-ASSEMBLE trial 1 outcome (ADDENDUM-1, sha256 08c77932...)

Measured (tools/assemble_parity.py, scored world, 11550 records,
6,356,965 rendered events): criterion 1 FAIL (36 representable fields
compared, 12 disagree, 5496 disagreements: egress_dest 1558, dest_host
1555, api_name 1016, change_ticket 404, process 317, cmdline 317,
powershell 181, archive_process 122, proc_execs 15, distinct_hosts 9,
approved_tool 1, off_hours_logons 1); criterion 2 FAIL (recall_entity
0.855 -> 0.770, precision_day 0.538 -> 0.460, recall_day 0.618 -> 0.550,
cases 288 -> 300, false-benign 0 -> 0); criterion 3 PASS (3 of 3 seeded
permutations identical). Per the falsifier, assemble.py ships marked
"parity not proven".

Diagnostic ablation (tools/diag/assemble_ablation.py, not a trial): the
whole recall loss is the LOGGING field group (generator records with only
the logging group assembled: recall_entity 0.733; assembled records with
only the logging group from the generator: recall_entity 0.879,
precision_day 0.479). Flags, distinct counts, cov fields and counts move
nothing. Notable values and categories move precision (0.513 and 0.497
when swapped alone).

## P-ASSEMBLE-2: an explicit source-health input

Change: assemble(..., health={(entity, day): {field: value}}) supplies the
LOGGING-channel fields (vol_log_events, seq_gap_max, heartbeat_missed,
auditd_lost_delta, tamper_event, tamper_1102, tamper_104, tamper_1100,
tamper_7036, tamper_6006_no_6005, clear_tombstone_written,
log_full_event, fwd_log_events, recon_missing_interior,
recon_missing_head) from collector / agent / forwarder monitoring. A
health value overrides the event-derived value for that field; absent
health keeps the trial 1 behaviour. In the harness the health feed is
rendered from the generator records (these are facts about the
telemetry pipeline, not about the entity's own events). Nothing else
changes: no rule, threshold, renderer convention or detector moves.

Prediction (known from the ablation, so this trial tests the plumbing,
not a hypothesis): recall_entity about 0.879, precision_day about 0.479.

Criteria:
1. recall_entity on assembled records >= 0.835 (generator 0.855 minus
   0.02) and false-benign 0.
2. precision_day >= 0.45.
3. Order independence still holds (3 seeded permutations).
4. Field parity on the logging fields: 0 disagreements.
Falsifier: any of 1 to 4 fails. Either way the measured numbers are the
"measured limits" of the event path in INTEGRATION.md, including the
precision cost versus generator records (0.538).

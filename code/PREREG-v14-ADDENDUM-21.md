# Pre-registration v14, addendum 21 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before any Credential Access depth content ran on any
world. (Numbered 21 because 16 to 20 are the P-ALERTECON addenda on the
alert-economy branch.)

## P-DEPTH6: Credential Access sub-technique depth

Before (v14.3 / tool-v15, results hash ead365d0...): Credential Access is
covered by exec_cred (T1003.001 to .008) only; the other 42 subs of the
ATT&CK TA0006 page (50 in all) are unclaimed.

Change: a sixth tactic in umbra_core/depth4.py's content tables, drafted
here from public detection content (tools/depth6_drafts/depth6_credaccess.py)
and checked by tools/depth6_drafts/depth6_selfcheck.py before any world ran:
30 subs, 78 variants, 44 twins, every sample matches its own regex, no twin
matches any regex, no variant or twin matches any existing depth4 tactic.
Not claimed here, with reasons: T1555.002, T1606.001, T1556.004 (network
device commands: the agnostic engine), T1552.008; T1056.003 and .004 are
skipped by the Collection table already. Dual-tactic subs T1557.001 to .004
and T1056.001 and .002 are claimed by the Collection content for the same
command lines; a second rule on the same evidence would double count it,
so they are excluded from the Credential Access denominator as "claimed
elsewhere" like the perimeter C2 subs.

One allowance in the content contract test: the link-local metadata
address 169.254.169.254 joins loopback and 0.0.0.0 as a non-host literal
the syntax itself needs (T1552.005 IMDS credential theft cannot be written
without it).

New RULE detector rule_credaccess_cmd (family RULE, channel exec, weight
1.5, not anchor qualifying), wired exactly like rule_c2_cmd. Frozen world
seed index: "Credential Access": 5. Claim rule, drop rule, evasion table:
identical to P-DEPTH4 / P-DEPTH5.

Ship criteria (all), mirroring ADDENDUM-8:
1. After the drop rule, 0 benign fires in every depth world.
2. Scored world unchanged: cases, precision_day, recall_entity,
   false-benign identical to the tool-v15 run (hash ead365d0...) except
   fields that only add the new tactic.
3. The five existing depth tactics' per-sub claims and per-variant rows
   identical to before.
4. Determinism: two full runs with identical results hashes.
5. Full test suite passes, including the content contract tests for the
   new tactic.
Falsifier: any of 1 to 5 fails. Then rule_credaccess_cmd is removed from the
DETECTORS table and the Credential Access content stays unclaimed.

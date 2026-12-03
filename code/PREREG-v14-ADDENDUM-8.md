# Pre-registration v14, addendum 8 (Claude Opus 5.5, Dec 3 2026, night PT)

No em dashes. Written before any C2 depth content ran on any world.

## P-DEPTH5: Command and Control sub-technique depth

Before (results of the depth4 runs, hash 03c43dd3...): Command and Control
4/27 pairs (T1071.004, T1090.003, T1102.002, T1568.002 from the
perimeter world).

Change: a fifth tactic in umbra_core/depth4.py's content tables
(Command and Control: 14 subs, 32 variants, 38 + 2 twins; 9 subs SKIPPED
with reasons), drafted by a subagent from public detection content and
reviewed here before any measurement. Review edits: the two T1132.001
variants narrowed to base64 of RECON output (the draft also matched the
ubiquitous HTTP Basic-auth idiom, curl or PowerShell), with that
Basic-auth form added as a twin in both shells. New RULE detector
rule_c2_cmd (family RULE, channel exec, weight 1.5, not anchor
qualifying), wired exactly like the four depth4 detectors (onboarding
sub-pairs, raw rule pass, scorecard via the depth4 claims).

World seeds: the depth4 world seed index becomes an explicit frozen map
(Collection 0, Discovery 1, Impact 2, Lateral Movement 3, Command and
Control 4) instead of the sorted tactic order, so adding a tactic cannot
move the four existing worlds. Prediction: the four existing tactics'
depth4 measurements are byte-identical.

Claim rule, drop rule and evasion table: identical to P-DEPTH4.
Ship criteria (all):
1. After the drop rule, 0 benign fires in every world.
2. Scored world unchanged vs the label-free run (hash 1cfa84c2...):
   cases, precision_day, recall_entity, false-benign identical.
3. The four existing depth4 tactics' per-sub claims and per-variant
   rows identical to before.
4. Determinism 100 over two full runs with identical hashes.
5. Full test suite passes, including the content contract tests for the
   new tactic.
Falsifier: any of 1 to 5 fails. Then rule_c2_cmd is removed from the
DETECTORS table and the C2 content stays unclaimed.

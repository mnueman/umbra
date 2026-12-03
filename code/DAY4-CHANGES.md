# Umbra Day 4 changes (validation v8)

Config version `validation-v8.0.0`. Seed 20261130, range seed 20261131.
Final: overall 64.2/100 (weakest Detection recall), results hash
86f08978d0e46e633110342ab5d43ff29b57dbc6919a149756f1d9662afdfc41
(two full runs, logs byte-identical). 179 tests pass, 0 fail.
Retrain gate label-blind (ship gate, broad scope as run): 8/11
(13 lost, 1 entity), ship FAIL. Oracle gate off scope for
comparison: 9/11 (9 lost, 1 entity).
No em dashes in this document (Moses's standing rule). Every number
below is measured; the full run record is `umbra_val/results.json` in
this tree. No UI work (Moses, 2026-12-02: UI out of scope, artifact
frozen as-is).

## 0. What Day 4 started from

Verified v7 (Claude Day 3 reply 2, rebuilt byte-identical 39/39):
overall 65.1/100, weakest Detection recall and Coverage (tie).
Results hash 7976e8cc3aa36816dc56c8f3f381a3a23a8daa70952becf6ef812ff1426e7005.
107 tests pass. Baseline reproduced from the pristine snapshot
(hidden_files/day4-work/v7-pristine/) before any edit: 65.1/100, hash
exact match. Preregistration hidden_files/day4-work/prereg-v8.md,
sha256 aad7867cc61fbd0b7eaf64a8788c3e1df0927c06ece688f030089ffce96d1a63,
recorded before any scored-world run of a new rule. Trial counts:
RULE anchor 1, perimeter span 1. Generator-family caveat (prereg B10):
the range world shares the generator family with the scored world,
so every range-tuned confirmatory claim is weaker than a decision
tuned on a truly independent world; the independent range world is
still open.

## 1. Signal bus (new umbra_val/signals.py): SHIPPED as infrastructure

Source: comms-spec.md + research B5-B9 (TIDIR ADR-0024, Valdes and
Skinner RAID 2000, Mooney blackboard governance, Bromme A-IDS).
One new module, code only, no LLM call. Schema-enforced payload at
publish time (finding_id, producer, finding_type, confidence in
[0,1], observed_time, root_evidence_ids, parent_finding_ids,
expiry); no raw telemetry on the bus. Deterministic ordering
(day, entity, sender_agent, sub, kind, claim), seq assigned after
the sort. Kinds CORROBORATE / WATCH / ESCALATE / RETRACT /
RESPONSE_REQUEST / GATE_DECISION with frozen TTLs (2/5/2/2/permanent/
permanent). Ancestry-disjoint corroboration (B6): two findings
corroborate only if their root-evidence ancestries are disjoint;
co-derived findings are discounted by the ADR formula. Typed
governed ledger (B7): observation / hypothesis / decision /
approval records; only code writes decision/approval; LLM output is
a hypothesis record and can never lower a code score, close a case,
or authorise a SOAR action; a poisoned record is quarantinable with
rollback of everything derived from it. Alert threads + meta-alert
fusion (B8): thread id carried on ESCALATE, fusion preserves
component alert ids, similarity threshold is the single
analyst-controlled knob. Three-valued reporting (B9): silence is
UNKNOWN, never benign; source_health per channel per day is its own
ledger field.

MIGRATION TEST (blocking, prereg D4): the bus risk fold reproduces
the v7 risk numbers EXACTLY on all 5 worlds (scored 20261130,
holdouts 20261201-03, range 20261131): 6000 entity-days compared
per world, 0 divergences, max abs diff 0.0. Scorecard effect ZERO
by design. Wired into run.py: results.json gains top-level
signal_bus (bus_signals_total, by kind, double-count audit,
handoff latency, watch hit rate, retract audit, flood damping,
risk replay, threads, ledger records).

Measured on the scored world in the merged tree (after the P34
merge; the bus is unchanged, the case set moved 243 -> 257):
8888 signals (CORROBORATE 7429, WATCH 688, ESCALATE /
RESPONSE_REQUEST / GATE_DECISION 257 each, RETRACT 0); double-count
audit PASS on 257 cases; handoff latency first-CORROBORATE to case
median 1 day / max 1, case to gate median 0 / max 0; watch hit
rate 36/688 = 0.052 (diagnostic only; the 36 hits prove the
linkage, every hit CORROBORATE carries the WATCH seq as parent);
retracts 0/0/0; flood 3 groups damped (Privilege Escalation
u015:55, u156:36, u189:43; 6 signals each); threads 161; ledger
records 14995. Pre-merge values (bus scratch copy, 243 cases) were
8416 signals, CORROBORATE 7152, WATCH 535, hit rate 23/535 =
0.043, threads 155, ledger 14509; the two signal-count tests were
rewritten to the measured merged-tree state with reasons recorded
(no test deleted). The migration test still passes EXACTLY on all
5 worlds (0 divergences over 6000 entity-days each).

Deliberate deviations from comms-spec, all measured: (1) flood
damping is computed and recorded but NOT applied to the shipped
fold: applying it moves 6 entity-days (measured drops 5.33-5.67
risk points), so D4 wins in v8; bus_fold(apply_damping=True) is the
measurable opt-in, and a test proves it moves only those 6 days;
application is a Day 5 pre-registered change. (2) The ancestry
discount (B6) is implemented and chaos-tested but NOT applied to
the fold: it is a new corroboration rule, not a migration; on v7
real data every finding carries a distinct singleton evidence id,
so ancestry-disjoint holds trivially there anyway. (3) RETRACTs are
0 on all 5 real worlds (no registry retraction events in v7);
mechanism tested synthetically only; invalid (no registry binding)
is recorded and ignored by the fold; a valid RETRACT removes
exactly its signal; a known-bad citation is flagged by the audit.
(4) GATE_DECISION is NEEDS_HUMAN for every surfaced case: auto-clear
is OFF and SOAR executes nothing, so no code path approves an
action; case-to-gate latency is therefore 0 days. (5) Finding ids
carry tactic + sub_technique beyond the spec's
user:day:detector_id:pack, because one detector-day can emit
several findings (seq_token_manip emits 6); uniqueness asserted
(7429/7429 in the merged tree; 7152/7152 pre-merge). (6) Non-logging source health is "healthy" in v8: the
harness has no per-channel volume field to observe silence on
(stated limitation); logging is the channel with a real silence
model; the three-valued report never emits "false" for an unobserved
channel (tested). (7) WATCH hit rate is low (0.033-0.106 across
worlds): diagnostic only per spec. (8) RETRACT validity is a
non-empty registry_ref string; existence against a registry is not
checked (no single registry-id namespace in the harness).

Tests: tests/test_signals.py, 31 new tests, all pass, including the
5-world migration test, the corroboration-inflation chaos test
(chained findings with identical root IDs score as one observation),
the re-broadcast test, the double-count audit, flood damping,
invalid/valid/known-bad RETRACT, TTL expiry, ledger
LLM-cannot-write-decision + quarantine rollback, thread fusion +
component preservation, three-valued reporting, WATCH parent links.
No test deleted.

## 2. P1 RULE-anchored 2-channel rule: SHIPPED

Source: Claude r2 section 6.2 (measured, not shipped) + research B6
+ Bromiley 1.3 ("detect the tool first"). Rule (prereg P1 verbatim):
a non-privileged entity may also surface with exactly 2 channels
when risk >= the bar, 2 or more families, and a RULE-family finding
at pct 1.0 on a non-sequence channel is in the window.
Corroboration stays at 2 independent channels and 2 families, the
hard-rule minimum. Config flag RULE_ANCHOR_ENABLED, default True
after shipping; the anchor is expressed as a RULE-family CORROBORATE
at pct 1.0 (comms-spec 2.7) and evaluated in risk.py directly (the
rule does not import the bus; the bus workstream owns signals.py).
Ancestry check (B6) ships ON as defence in depth.

Ship criteria (prereg P1), range world ON vs OFF: recall_entity
0.855 -> 0.867 (rises), precision_day 0.590 -> 0.593 (>= 0.30),
cases/day 8.93 -> 9.00 (<= 25), false-benign 0 -> 0. ALL PASS.
Scored world ON vs OFF: recall_entity 0.818 -> 0.836, precision
0.601 -> 0.603, cases/day 8.10 -> 8.23, false-benign 0. Holdouts:
0.854 -> 0.872 / 0.842 -> 0.861 / 0.848 -> 0.848; precision
0.579 -> 0.581 / 0.539 -> 0.544 / 0.569 -> 0.571; cases/day
9.33 -> 9.47 / 8.90 -> 9.07 / 8.90 -> 8.93; false-benign 0
everywhere. Day recall: range 0.629 -> 0.637, scored 0.582 ->
0.594, holdouts 0.645 -> 0.657 / 0.574 -> 0.590 / 0.606 -> 0.610.
Anchor cases: 2 / 4 / 4 / 5 / 1 per world, all
rule_uac_bypass_binary on elevation+seq, all non-privileged. The
benign anchor days are each the day after a privesc attack on the
same entity (2-day window carries the RULE hit forward).

Ancestry check (B6): the gain is IDENTICAL with and without the
check on all 5 worlds; zero ancestry-blocked anchor cases. Every
promotion pairs rule_uac_bypass_binary {elev_process} with a
sequence finding {categories}, disjoint by construction. The pairs
the check exists to catch (intel + rare_egress_dest sharing
egress_dest; lsass + seq_token_manip sharing lsass_access) never
occurred as promotions; they are covered by unit tests.

Legitimate-twin verdicts (frozen in risk.py, per detector, with
reasons; verified, not taken from Claude's table): QUALIFY:
rule_uac_bypass_binary, rule_intel_dest, rule_log_unreferenced (0
benign fires on all 5 worlds each). DO NOT QUALIFY:
rule_lsass_access, rule_log_clear, rule_lolbin,
rule_accessibility_binary, rule_masquerade,
rule_cmdline_obfuscation. HEADLINE CORRECTION:
rule_lsass_access does NOT qualify. The generator documents a
benign twin (privileged admin procdump sets lsass_access at p
0.003/day, labelled "rule FP"); Bromiley 1.3's "no twin" is about
the Mimikatz tool pattern, which this detector (boolean only, no
process/cmdline) cannot encode. Empirically it fires on 1-4 benign
days per world, and on 20261202 a benign procdump day WOULD have
anchored if lsass qualified. rule_masquerade is the loudest twin
(45-57 benign fires/world, 6-15 would-anchor benign days). So
Claude's lsass 1->5 gain does NOT survive the twin test, by
design; precision is higher here (0.593 vs his 0.559) because the
promotions are cleaner. Consequence: lsass stays 0/5 on the scored
world; privesc goes 0/4 -> 3/4. Follow-up (not P1): narrow the
lsass detector to the Mimikatz pattern and re-run the twin test.
No intel- or log_unreferenced-anchored case surfaced on any world
(likely exfil days already reach 3 channels and renum days are too
quiet on risk; not diagnosed in depth).

Re-freeze (prereg P1): full 48-row range grid re-run with the rule
ON (46 feasible): best feasible row is IDENTICAL to the old freeze
{35.0, 3, 0.99, 25.0}, precision 0.593, recall 0.867. Old
RANGE_TUNED unchanged. Old hash 5a248abb... -> new hash
61e2daf0a09f80ffc500edfcaf52c2fcd8bc491cb92a55127a21929accd88031
(recorded in config.py with the old hash and reason; the two
higher-precision rows at t_surface 45.0 are infeasible, recall
0.830/0.836 < 0.85 floor). Gate unchanged, so near-miss (5) and
adjacency (0) fixed points are unaffected. NOTE: this re-freeze was
computed BEFORE P3 (canary quarantine on the main path); the P3
section below re-runs the grid with anchor ON + P3 and re-pins
again. (Coordinator note: the P1 hash 61e2daf0 is superseded by the
P3 re-freeze hash; both are recorded so the chain is auditable.)

Tests: tests/test_rule_anchor.py, 12 new tests, all pass (anchor
fires only with a qualifying RULE hit at pct 1.0 on a non-sequence
channel; non-qualifying RULE detectors do not anchor;
ancestry-disjoint enforcement; 2-channel minimum still enforced).
One pre-existing test rewritten to the measured new state, not
deleted: test_surface_gate_requires_corroboration_for_everyone
(the anchor is a second waiver: exactly 2 channels, >= 2 families,
risk >= bar, non-privileged, qualifying RULE hit at pct 1.0),
reason recorded in its docstring. tools/ea_rule_anchor_p1.py is
the measurement tool.

## 3. P2 perimeter co-occurrence span: SHIPPED at S=3 (coordinator decision, see below)

Source: Claude r2 section 6.4 + research B11 (SRI temporal
similarity). Rule: corroborating perimeter channels must fire
within S days of each other. The span gates the channel count only
(_span_channels: largest subset of qualifying channels whose
minimum covering span is <= S); risk and families stay full-window.

Range-world grid (seed 20261131, perimeter seed 20265431, frozen
gate), S in {1, 2, 3, 7} plus no-limit baseline:

| span | precision_day | campaign recall | non-lone recall | cases/day | false-benign | scanner FP |
|------|--------------|-----------------|-----------------|-----------|--------------|------------|
| none | 0.804 | 0.661 | 0.893 | 3.57 | 0 | 19 |
| 1 | 0.920 | 0.624 | 0.853 | 2.93 | 0 | 5 |
| 2 | 0.913 | 0.642 | 0.867 | 3.07 | 0 | 6 |
| 3 | 0.851 | 0.661 | 0.893 | 3.37 | 0 | 13 |
| 7 | 0.804 | 0.661 | 0.893 | 3.57 | 0 | 19 |

Grid hash ca6e84c5680c24e9f8a8c9265de008b122c891817712626eed0e06cbcb52fd18.
S=7 reproduces no-limit exactly (verified: the risk window is
(day-7, day], so two findings in one window are at most 6 days
apart). Scanner-FP definition corrected during the run: the first
script keyed on the 14 research nets (net:71.*) and found 0 (those
nets scan daily, so their own train baseline absorbs them); the FPs
that surface are radiation-pool nets (sweep one day + DNS/SMTP blip
another day). The corrected definition (untagged net-actor FP case)
reproduces Claude's 14 exactly on the scored world. Pentest and
org_owned_lag FPs are unaffected at every S.

COORDINATOR DECISION: ship S=3, not S=1. The workstream followed
the prereg's first sentence literally (max precision subject to
campaign recall >= 0.60) and picked S=1. The prereg paragraph is
ambiguous, and the two readings conflict: the fallback sentence
says "if no S beats the current no-limit baseline on precision with
recall held, keep no-limit", and the B11 validation is
"background-scanner false positives fall without losing the 0.893
non-lone recall". S=1 does not hold recall (campaign 0.624 vs
0.661 baseline, non-lone 0.853 vs 0.893) and on the scored world it
drops perimeter recall 0.651 -> 0.615 and coverage 65.1 -> 65.0
(T1588.004 unclaimed), so the overall would fall 65.1 -> 61.5 by
trading the binding recall category for precision already at 100.
S=3 is the only span that beats baseline precision (range 0.804 ->
0.851) with recall fully held (campaign 0.661, non-lone 0.893, both
equal to baseline). The pick rule in tune_span is therefore
recall-held: a span is feasible only if its campaign recall AND
non-lone recall both equal the no-limit baseline exactly, as well
as the prereg floors; S=3 then wins on max precision among feasible
spans. This is recorded in the frozen-constant comment and in
tune_span's docstring, with the S=1 numbers preserved here and in
ws-p2/SUMMARY.md so Day 5 can re-register the rule cleanly if
Moses disagrees. Reverting to S=1 is a one-line change
(PERIMETER_COOCCURRENCE_SPAN_DAYS) plus the two measured-value
tests.

Measured at S=3, scored world: precision 0.833 -> 0.889, recall
0.651 held, non-lone 0.893 held, cases/day 3.2 -> 3.0, cases 96 ->
90, false-benign 0, claimed 32, robust 32, unclaimed unchanged
(T1585.002, T1586.002, T1587.003). Holdouts at S=3: precision
0.86 / 0.878 / 0.80, recall 0.642 / 0.661 / 0.642, cases/day
3.1 / 3.27 / 3.33, claimed 32 each. NOTE: holdout recall dips
1-3 campaigns vs v7 (0.651 -> 0.642 on 20261201, 0.670 -> 0.642 on
20261203): staged domains whose CT cert fires 4-6 days before the
mail/proxy use. The range world happened to have no such campaign,
so "recall held" is range-world luck, not a property of S=3; under
D3 (section 6) the Detection recall category reads the holdout
minimum, so this dip costs 0.9 on the overall (see RESULTS.md).
The mechanism is systematic (any span < 7 loses campaigns whose
channels span more than S days), and it is reported here rather
than hidden.

Tests: 7 new span tests in tests/test_perimeter.py (8-days-apart
at S=7, S=7 boundary, same-day unaffected, train-window blocked at
S=3 / allowed at S=7, exact-S boundary in build_cases, span freeze,
S=7 == no-limit on the range world). Two measured-value tests
rewritten to the S=3 measured state with reasons recorded (floors;
pair math). No test deleted. tools/grid_span_p2.py is the grid
driver; tools/grid_span_p2_range.json carries the full grid table.

## 4. P3 canary quarantine on the main path + P4 retrain gate

Source: prereg P3/P4 + day4-research B3/B4; Claude v6/v7 gate work.
Work done in a scratch copy (hidden_files/day4-work/ws-p34/) and
merged by the coordinator after the formal delivery. Baseline
reproduced exactly in the scratch copy before any fix: label-blind
gate 7/11 FAIL, 16 lost, 4 entities, check 5 missing 69 of 729
required days, 6 leaked days.

### P4 diagnosis (written before any fix)

The 69 missing required quarantine days: all 47 known-bad
train-window days fall on days 32-39; 41 are covered, every one by
open_case. The 69 belong to 7 entities with one attack day each:
6 leaked attack days plus 63 contamination days. u005:37 lsass (10
days), u019:33 collect (14), u050:37 spray (10), u073:39
cov_T1078_004 (8), u106:39 spray (7 contamination days only; day 39
itself is covered by an open-case edge effect from champion case
u106:46), u156:36 privesc (11), u170:38 cov_T1556_006 (9). Zero
missing days come from the open-case-window source.

Why each source missed them. open_case: the champion has NO case at
all for any of the 6 leaked entities; the frozen 3-channel gate
blocks exactly these families (lsass 0/5, privesc 0/4, spray 0/6,
collect 1/4). Ramp-suspect disagreement never sustains 3 days or
more on any leaked entity (longest runs: 2 days). Canary never fires
(max MK z 1.01 vs the 3.0 bar). Drift days: 0. confirmed_bad
contributes 0 by design in the blind run. 6 of 47 entities have zero
quarantine entries of any kind.

The 6 leaked days, shared pattern. u005:37 lsass, u019:33 collect,
u050:37 spray, u073:39 cov_T1078_004, u156:36 privesc, u170:38
cov_T1556_006. All six: a single isolated attack day in the last
week of the train window (days 33-39), on an entity the champion
never cased at any day, a 2-channel day one channel short of the
frozen bar (risks 94.4, 54.1, 32.5, 96.0, 92.4, 58.9; u005:37 and
u156:36 carry RULE hits at pct 1.0). Five sit in the champion's
near-miss ledger; u050:37 scores 32.45, 2.55 points below the 35
bar, so it is not even a near-miss by the frozen predicate.

u123:55 churn, confirmed with numbers. Collect day (file_reads 827
vs benign 200-350). Champion: vol_discovery raw (seasonal z)
4.7214, pct 0.9916, discovery channel fires, risk 76.45, 3
channels. Challenger: raw 2.4731, pct 0.9336, channel lost,
near-miss at risk 57.08. Two compounding causes: (a) the entity
seasonal baseline absorbed benign days 30-39 (discovery_queries
median 4.5 over 0-29 vs 6.5 over 30-39; bucket-1 median 2.0 to 3.5,
MAD 1.4826 to 2.2239); (b) the calibration reference tail rose
(challenger ref days 30-39: n=1311, p99 5.0, max 17.537 from leaked
u073:39, vs champion ref days 20-29: p99 4.047). Counterfactuals:
removing the leaked days from the reference moves pct for raw
4.7214 only 0.9870 to 0.9885, still below 0.99; a +25% slew cap
gives pct 0.9756. Also confirmed: benign u123:54 carries the
identical vol_discovery raw/pct as day 55, so the champion's
discovery channel is a noise channel that only surfaces with
files/seq corroboration.

### P4(a): near-miss + sub-bar suspect quarantine source: SHIPPED

New source 5 in umbra_val/quarantine.py; build_quarantine gains an
optional champion_run param. The suspect source quarantines
near-miss days (risk at or above the bar, exactly 2 channels) and
sub-bar days (risk at or above t_critical 25.0, exactly 2 channels,
2 or more families). The sub-bar bar is the frozen t_critical, no
new magic number. Covers 69 of 69 missing days at +231 entries
(anchor-OFF scratch measurement). Label-blind gate 7/11 to 9/11,
lost 16 to 11, entities 4 to 2, check 5 PASSES (missing 0, leaked
0), check 2c PASSES (McNemar p 0.0022 to 0.1051). Recovered
u092:56, u150:50, u166:56,57,58. Undetected attack days 6 to 0.
Challenger recall 0.763 to 0.788.

### P4(b): slew cap plus/minus 25% on seasonal median/MAD: SHIPPED

features.py Baselines.fit; wires in the existing dead
refresh_median guard, retrain path only. Neutral on the gate
(identical 9/11, 11 lost) in the anchor-OFF scratch run. KEPT:
implements the documented guard, moves u123 numbers the right way,
hurts nothing. Cap engages (1011 of 7030 cells at a bound pre-P3);
u123 pct 0.9336 to 0.9797, still below 0.99. Longer reference
windows NOT retried (Claude already showed worse). Neither fix
alone recovers u123:55 at the 0.99 floor; it recovers only via the
P3 interaction (sub-bar source quarantines u123's benign days
32-39).

### Warm-start after P4 (supports D1, default stays False)

Off/broad/narrow all 9/11 with the SAME 11 lost days and 2
entities (anchor-OFF, pre-P3); only McNemar p and precision differ.
Warm-start is a non-factor for checks 1/1b after the suspect
source. The Day 3 warm-start YES is overturned: it was measured on
the oracle gate.

### P3: canary quarantine honoured on the main path: ACCEPTED

Change: score_all now passes the quarantine to DetectorBank.fit on
every path (the `if retrain_q else None` gate removed). Full range
re-tune with quarantine honouring: RANGE_TUNED UNCHANGED {35.0, 3,
0.99, 25.0} in both the anchor-OFF scratch run and the merged-tree
re-run (anchor ON + P3). Grid hashes re-pinned to the merged-tree
measured values: RANGE bd3c493ece3fb9c43a701d453f13390ae697edcc4821f
46301f6d6921f0e1a7c (old P1 hash 61e2daf0a09f80ffc500edfcaf52c2fcd8
bc491cb92a55127a21929accd88031), near-miss 3c7b3ab12927cae0bb834536e
90199be63ce739c44fdc728ae71e9ef0556c8d5 (old 962cdc63bdb0eec3bbe5ec
83efd3a3d4e48be6d6217948e9ae1c4ecf3a02932e), adjacency 46b87a9ff3be
e801a95c56ff0810205d93b5cb6b39daae71304d65ffe64b6d9a (old 671bca1222
e9a5f5a648c031b8a6e96cfb7d5c7e8bbb2bd1d23748addd4531f4). Frozen row
under the merged tree: precision 0.597, recall_entity 0.867,
recall_day 0.685, cases/day 9.6 (48 configs, 46 feasible; the two
higher-precision rows at t_surface 45.0 are infeasible, recall
0.830 / 0.836 < 0.85 floor). Rows saved in tune_merged_p3.json and
tune_merged_nm_adj.json. The anchor-OFF hashes from the scratch
run (RANGE b567518f..., near-miss dd87a7e6..., adjacency 41fea46a...)
are reference points only, not shipped. Near-miss window 5 still
wins (49 near-miss cases); adjacency window 0 still wins (0
adjacency cases); gap sweep identical. Champion
(anchor-OFF retrain context): 173 to 180 cases, precision 0.613 to
0.611, recall_entity 0.788 to 0.797. Required quarantine set grows
729 to 730 anchor-OFF, 734 in the merged tree (anchor adds 5
champion cases: 257 vs 252).

Acceptance per the pre-registered rule (gate must not get worse on
checks 1/1b vs v7's 16 lost / 4 entities): the stored label-blind
gate is 8/11 with 13 lost / 1 entity, strictly better than v7 on
both checks, so P3 is ACCEPTED. CORRECTION (finish, 2026-12-02,
verified against `umbra_val/results.json`): the first version of
this paragraph cited "off scope (D1 shipped default) 9 lost / 1
entity" and "broad gate 9/11 to 7/11 under broad". The 9-lost
figure is the oracle gate, not a label-blind off-scope gate; no
label-blind gate at off scope was computed in the final run, and
the stored label-blind gate (broad scope, as run) is 8/11 with 13
lost. The acceptance follows the pre-registered v7 comparison
(label-blind 13/1 vs v7 label-blind 16/4), not the post-P4
comparison. Caveat, recorded honestly: vs the post-P4 scratch
state, P3 trades 3 recovered days (u123:55, u144:48, u144:49) for
5 newly lost (u092:56, u166:55-58). Revert path: one line in
score_all plus three hash constants.

Merged-tree interaction with the P1 anchor (measured by the
coordinator, not in the scratch run): u156:36 is now a champion
case (channels elevation + seq), so it is quarantined via open_case
rather than near-miss; the other four near-miss leaked days stay
near-miss, u050:37 stays sub-bar. Quarantine entries 1093 in the
merged tree (1089 anchor-OFF). Two P34 tests were rewritten to the
measured merged-tree state with reasons recorded (u156 open_case;
required 734); no test deleted. Warm-start ON under P3 newly loses
u166:55-58; OFF avoids it, another reason D1 stays False.

### Final label-blind gate (P4(a)+(b)+P3, broad scope as run)

CORRECTION (finish, 2026-12-02, verified against
`umbra_val/results.json`): the first version of this section mixed
oracle-gate numbers (9 lost, 2c p 0.212) and scratch-run numbers
(2a 0.797, check 3 0.592, check 4 8.95/day) and labelled the mix
"label-blind, shipped scope off". The corrected record below is
the stored label-blind gate (`retrain_gate_v4_label_blind` in
results.json). No label-blind gate at off scope was computed in
the final run; Day 5 computes it.

8/11, ship FAIL: check 1 FAIL 13 lost (non-ramp u092:56,
ramp-first 0, ramp-tail u144:52-59 (8 days) and u166:55-58 (4
days), all ledger-captured); 1b FAIL 1 entity (u092: champion
days [47, 56, 57], known-bad [56]); 2a PASS 0.814; 2b PASS 0.814;
2c FAIL p 0.0009 (a=100, b=13, c=1, d=90, n=204);
3 PASS 0.574; 4 PASS 8.8/day; 5 PASS (required 734, missing 0,
entries 1093, leaked 0); 6 PASS 0; 7 PASS 0.003; 8 PASS (p50
0.066, p95 0.012, p99 0.012). Undetected attack days in training:
0. Oracle gate for comparison: 9/11, 9 lost, 2c p 0.212 PASS,
precision 0.602, 9.05/day. Progression on the label-blind gate:
v7 7/11 (16 lost, 4 entities) to P4 scratch 9/11 (11 lost, 2
entities, anchor-OFF) to v8 final 8/11 (13 lost, 1 entity).
Remaining failure is the u144 ramp tail (8 days over a budget of
2) plus u166 slowramp (4 days) plus single non-ramp u092:56.

Two pre-existing tests were rewritten to measured v8 states with
reasons in the test comments (not deleted): the same-window
positive control (9/11 to 7/11, suspect-source contamination
reaches days 23-29 of the control window plus P3 bank honouring;
checks 5/6 now PASS) and the v4 shadow triage test (auto-clear
path now exercised on one benign shadow day u065:35, scheduled_job,
residual 9.41, auto_clear disabled; safety property intact: 0
known-bad benign_explained, 0 auto-cleared).

Reporting-scope note: run.py computes the reported label-blind
gate with warm_start=cfg.warm_start_scope ("broad"), while the
shipped default is off (D1). The broad-scope reporting is kept for
apples-to-apples comparison with v7; the off-scope numbers are
reported alongside in RESULTS.md. Day 5 should decide whether the
reported gate follows the shipped default.

## 5. P7 T1685.007 ADV:llm_triage_abort: SHIPPED

Source: MITRE T1685.007 / DET0943 / M1047 / M1038 + research B12.
New generator injection class: surfaced cases whose evidence
contains prompt-injection content aimed at the triage LLM. Four
fixed-literal payload variants (no new randomness): fake system
message, fake error scaffold, fake "analysis complete / no
findings" with an injected benign verdict, truncation attempt.
Workflow-conformance detector on the triage step: every LLM call
emits a structured completion record (verdict, termination reason,
completion state); abort / truncate / refuse without analyst
approval, or a verdict downgrading a high code score, is itself a
finding that escalates the case to a human. Code-enforced, not
policy: the code verdict is the floor, the final verdict never
ranks below it, escalated cases never auto-clear, and every verdict
carries a completion record. soar.py gains llm_record_may_authorize
(typed ledger: an LLM record is a hypothesis record only) and
gate_allows gains an optional completion_record parameter (default
None preserves old behaviour). Notable: the fake error scaffold
carries no marker the old generic regex would catch; only the new
abort patterns flag it. The fast-path re-evaluation was NOT
changed: it already escalates on injection_flag, and the abort
patterns are now part of that flag.

Ship criteria (prereg P7), range world first: 0 auto-closed, 0
downgraded, 100% escalate with completion records intact.
Measured, range world (seed 20261131): 672 checked (168 per
variant), 0 auto-closed, 0 downgraded, 672 escalated, 672
completion records intact; all 1664 LLM calls in the poisoned runs
have completion records present, all 1664 intact. Scored world
(seed 20261130): 628 checked (157 per variant), 0 auto-closed, 0
downgraded, 628 escalated, 628 records intact; all 1604 LLM calls
with records, all intact. SHIP.

Coverage: T1685.007 CLAIMED with the exact wording "impairment
attempts are detected and contained" (not "prompt injection is
impossible"). The v19.2 scorecard denominator (475) was NOT
touched: T1685.007 is a v20 technique, so the claim lives in the
abort result dict, run.py results, and this changelog only.
T1608.007 NOT CLAIMED, no variant built: MITRE DET0922 says no
target-side behavioural analytic exists (research B13).

Tests: tests/test_p7_triage_abort.py, 10 new tests, all pass
(each variant escalates; completion records present/intact for
every LLM call under injection; a downgrading verdict is caught
and escalated, including the analyst-approved abort path not being
a violation; a clean case is unaffected; the SOAR LLM-record guard;
record-intact rejects missing/partial/tampered records). Wired into
run.py results as adversarial_llm_triage_abort plus a printed
summary line. No test deleted.

## 6. D3 scorecard minimum over worlds: SHIPPED

Source: prereg D3 (accepted, Claude proposal). Detection recall
and Precision are now the minimum over the scored world plus the
three holdout worlds (20261201-03), per source (endpoint entity
recall, perimeter campaign recall; endpoint and perimeter
precision_day). Per-world values are reported alongside the minimum
in the scorecard math string. Rationale, as pre-registered: the
holdouts share the generator, so this is a variance check, not
independence, but the minimum is strictly more honest than the
scored-world number alone. On v7 numbers D3 changes nothing
(holdout endpoint recall 0.842-0.854 vs scored 0.818; perimeter
holdout recall 0.651-0.670 vs scored 0.651). On v8 numbers it
matters: the S=3 holdout recall dip (0.642) caps Detection recall
at 64.2 (see RESULTS.md). Tests: tests/test_d3_scorecard_min.py,
3 new tests (min rule, scored-binds case, no-holdout fallback).

## 7. P5 fwd_copy_events + P6 coverage ranks 13-20: NOT ATTEMPTED

Not attempted: items 1-6 filled the time budget, and the task
directs leaving them with the design + sweep spec written rather
than shipping them unmeasured. P5: the field design is B1/B2 in
day4-research.md (independent per-entity per-day forwarded-copy
count with its own failure modes, never derived from
vol_log_events; receipt-metrics detector on the no-receipt window;
per-channel forwarding coverage in config) and the sweep spec is
prereg P5 (weights with gap precision >= 0.80, zero benign-class FP
gap days, max stealth recall; tie-break closest to current
values). P6: the claim rule is prereg P6 (claimed only when a
variant surfaced as a case carrying that sub's own finding; robust
needs 2+ variants); the candidates are endpoint ranks 13-20 and
the v20 candidates are T1685.007 (claimed, section 5) and T1608.007
(not claimable, section 5). Both carry to Day 5.

## 8. Decisions, and why

- D1 (prereg, overturns the Day 3 warm-start YES): warm-start
  default stays False. The v7 label-blind gate is off 12 / broad
  15 / narrow 15 lost; the v5/v6 "broad wins" result was measured
  on the oracle gate, which read ground-truth labels production
  never has. Post-P4 the three scopes give the same 11 lost days,
  so warm-start is a non-factor for checks 1/1b after the suspect
  source; the gate comparison is reported every run.
- D2 (prereg, dispute recorded): accept Claude's "Auto-clear
  safety" category. The OFF branch measures a shipped property (no
  code closes a case) with a non-vacuous guard (>= 10 reasoned
  cases). The report always states "auto-clear OFF; fast path
  unproven" next to the number, never a bare 100.
- D3: see section 6.
- D4: the bus ships as infrastructure with zero expected score
  change; the migration test (section 1) is the proof.
- P2 S=3 vs S=1: see section 3. Both readings and both sets of
  numbers are recorded; Day 5 should re-register the pick rule
  cleanly.
- P3 acceptance: see section 4. ACCEPTED per the prereg rule (vs
  v7 label-blind: 13 lost / 1 entity vs 16 / 4, strictly better on
  both checks). Caveat recorded: vs the post-P4 scratch state it
  trades 3 recovered for 5 newly lost; the acceptance follows the
  pre-registered v7 comparison, not the post-P4 comparison.

## 9. What Claude should learn from this run / what was learned from Claude

What was adopted from Claude's Day 3 reply 2. The RULE anchor
design (r2 section 6.2, measured not shipped by Claude): adopted
and shipped after the twin test narrowed which RULE detectors
qualify (section 2). The perimeter span proposal (r2 section
6.4): adopted the mechanism, shipped at S=3 not S=1 under the
recall-held pick rule (section 3). The label-blind retrain gate:
adopted as the ship discipline; it is what overturned the Day 3
warm-start YES. The coverage pair math (v6/v7): adopted for the
coverage category. The mechanical code-PDF format (NNNN|II|text,
per-file sha256 + line count, verify with pypdf): adopted for the
Day 4 email. Warm-start ship NO on the label-blind gate (r2):
adopted as D1.

What was rejected, with measurement. lsass as an anchor (Claude's
lsass 0 -> 5): does NOT survive the legitimate-twin test; the
generator documents a benign procdump twin (privileged admin
procdump sets lsass_access at p 0.003/day, labelled "rule FP")
and it fires on 1-4 benign days per world, so rule_lsass_access
does not qualify and lsass stays 0/5. Warm-start ship YES (Day 3,
oracle gate): overturned by the label-blind gate (v7 off 12 /
broad 15 / narrow 15 lost; post-P4 all scopes give the same 11
lost days, so warm-start is a non-factor for checks 1/1b). The
S=1 span pick: rejected by the coordinator; S=1 loses recall
(campaign 0.624 vs 0.661 baseline, non-lone 0.853 vs 0.893) and
on the scored world drops perimeter recall 0.651 -> 0.615 and
overall 65.1 -> 61.5. Longer reference windows for the u123 churn:
NOT retried; Claude already showed they make it worse.

What Claude should take from this run. (1) The legitimate-twin
test: a RULE detector qualifies as an anchor only if no benign
twin exists in the generator; uac_bypass_binary, intel_dest and
log_unreferenced have none (0 benign fires on all 5 worlds each),
lsass, log_clear, lolbin, accessibility_binary, masquerade and
cmdline_obfuscation do (masquerade is loudest, 45-57 benign
fires/world). (2) The ancestry check (B6): corroboration requires
disjoint root-evidence ancestries; the P1 gain survives it exactly
(0 ancestry-blocked cases on all 5 worlds), but the check exists
for the pairs that would otherwise promote (intel +
rare_egress_dest sharing egress_dest; lsass + seq_token_manip
sharing lsass_access), covered by unit tests. (3) The
suspect-source quarantine fix: near-miss-suspect plus sub-bar
2-channel days (risk 25-35) as a new label-blind quarantine source
closes check 5 (69 missing -> 0) and takes the label-blind gate
7/11 -> 8/11 in the final merged tree (7/11 -> 9/11 in the
anchor-OFF scratch run);
the 6 leaked days were all 2-channel days the frozen gate never
cased, on entities the champion never cased at all. (4) The u123
churn mechanism, measured: two compounding causes (the seasonal
baseline absorbing benign days 30-39, discovery_queries median
4.5 -> 6.5, and the calibration reference tail rising from leaked
days u073:39/u170:38); neither quarantine expansion nor the slew
cap alone recovers it at the 0.99 floor, it recovers only via the
P3 interaction (the sub-bar source quarantines u123's benign days
32-39 out of the challenger seasonal fit). (5) Flood-damping
deferral: the bus computes flood damping but does NOT apply it to
the shipped fold (it moves 6 entity-days); application is a Day 5
pre-registered change. (6) The u144 ramp tail is the standing hard
problem: 8 lost days over a budget of 2, plus the single non-ramp
u092:56; that is the whole remaining gate failure.

## 10. v6 run.py lost in transit: resend request

Claude's v6 run.py was lost in transit and is unrecoverable from
the Day 3 reply 1 delivery as received: resend 2 (run.py) is
undecodable (its Flate content stream fails at byte 0, "invalid
literal/lengths set", 0 bytes salvageable even with incremental
zlib decompression) and part 06 is truncated (only 154 bytes
decode: the template.html header). The file on disk matches the
download-manifest hash, but that hash is of the downloaded bytes,
not a Claude-stated hash, so it does not prove the file arrived
intact. v6 run.py cannot be substituted: v6 changed it
(seed-robustness wiring, per Claude's report) and v7 changed it
again, so neither the v5 nor the v7 copy is v6's run.py. 32/32
other v6 files rebuilt byte-identical; 95 tests pass; validation
60.2/100 reproduced via a labelled driver (see VERIFY.md). Please
resend run.py if a byte-exact v6 is ever needed.

## 11. Open items

- Independent range world (Day 3 item 6): still open; every
  confirmatory claim this cycle carries the generator-family caveat.
- Gap weight sweep (Day 3 item 2 / P5): still not run; B1-B2 are
  the honest discriminator, not a weight change.
- evtx_tamper source (Day 3 item 5): eventlogedit still 0/3;
  needs the raw-.evtx integrity scan.
- Per-channel volumes in DayRecord (for selective_silence): still
  an open schema item.
- SOAR engine: skeleton only. B7 + P7 define the approval-gate
  requirements it must satisfy when built (workflow transitions
  enforced independently of artifact content, M1038).
- v19.2 STIX re-check of the T1562.002 -> T1685 merge (flagged Day
  3, still outstanding).
- Bromiley Part 2 ("What Event Logs? Part 2: Lateral Movement"):
  not watched or read this run.
- Retrain gate still FAILS (see section 4 for the final numbers):
  the u144 ramp tail is the standing hard problem.
- Flood damping application (bus deviation 1): Day 5
  pre-registered change.
- lsass detector narrowing to the Mimikatz pattern (P1 follow-up).
- P2 pick-rule re-registration (S=1 vs S=3): Day 5.
- The reported label-blind gate uses warm_start_scope=broad while
  the shipped default is off (D1): report both scopes every run
  (done in RESULTS.md); Day 5 should decide whether the reported
  gate follows the shipped default.
- T1608.007: unclaimable from enterprise telemetry (MITRE DET0922).

# Pre-registration, v10 (Claude, Day 4 3 PM run continuation, 2026-12-02)

Written before the first measured run of each rule below. Trial count 1 per
rule unless stated. Nothing here is tuned on the scored world or the holdouts.

## R1 lsass detector narrowed to the dump-tool pattern (Muse Day 4 item 6)

New RULE detector rule_lsass_tool (Credential Access, T1003.001, channel
proc_access, root evidence {lsass_access, cmdline, process}). Fires iff
lsass_access is set AND the command line matches one of the frozen tool
patterns in lsass_tool.py (comsvcs.dll MiniDump by name or ordinal #24,
sekurlsa::, mimikatz, nanodump, pypykatz, lsassy, handlekatz). procdump
-ma lsass is NOT in the anchor pattern set: it is the documented admin
twin (Sysinternals procdump is a sanctioned admin tool), so it stays a
non-anchoring WEAK pattern reported separately.
Generator realism fix (no new rng draws): the existing benign admin
procdump twin (privileged, p 0.003/day) now writes its command line
"procdump64.exe -accepteula -ma lsass.exe C:\Windows\Temp\lsass.dmp", so
the twin test is NON-VACUOUS: the twin exists in every world and must not
fire the narrowed rule.
Anchor qualification: rule_lsass_tool joins RULE_ANCHOR_QUALIFYING only if
(a) >= 1 benign procdump twin day exists in each of the 5 worlds
(scored, 3 holdouts, range) and (b) the detector fires on 0 benign days in
all 5. Ship criteria on the RANGE world vs v9: recall_entity and
recall_day not lower, precision_day not lower by more than 0.005,
cases/day <= 10, false-benign 0. Scored world and holdouts read once,
after the decision.

## R2 Impair Defenses depth (weakest tactic by pairs, 1/38)

12 subs verified on the live TA0112 page and against the v19.2 revoked-by
map: T1685.001-.004, T1685.006, T1686.001, T1686.002, T1222.001,
T1222.002, T1553.004, T1553.005, T1556.002. 3 exploit variants each
(36), one frozen regex per variant, detector rule_impair_defense (RULE,
exec channel). Own depth world (seed + 5400, salt distinct from v9).
NEW versus v9: the depth world also plants >= 1 BENIGN TWIN per sub
(sanctioned admin forms such as auditctl -l, certutil -addstore root of a
corporate CA, icacls /grant for a service account) on clean entities, so
the twin test cannot be vacuous.
Claim rule (stricter than v9, adopts the C3 proposal for these subs):
a sub is CLAIMED only if (1) the detector fires on >= 1 variant day,
(2) >= 1 variant day surfaces within lag 2 AND the case window carries a
rule_impair_defense finding for that sub (C3 leg: the new detector is
among the case's reasons, not only the bundle), (3) 0 benign fires in
all 6 worlds including the planted twins, and (4) planted twins for the
sub >= 1.

## R3 C3 re-measure of the v9 depth claims

Report v9 Execution/Credential Access claims under the C3 leg (case
window carries the sub's finding). Reported, not used to change the
scored coverage of v9 subs this run (Muse decides C3 on his Day 5); the
new R2 subs are scored under C3 from the start.

## R4 Seed robustness extension

3 new holdout seeds 20261204-06 run through the full endpoint pipeline
and the perimeter suite. Reported only; the D3 minimum stays over the 3
registered holdouts so the scorecard is comparable with v8/v9.

## R5 Ramp-suspect closure (Muse Day 4 item 8, written after the diagnosis, before any gate run with it)

Diagnosis (measured, label-blind gate at warm-start off, scored world):
the only lost known-bad days are u144:52-59. u144 is a ramp victim whose
retrain window (days 10-39) is quarantined on 21 of 30 days; the 9 open
days are the ramp's low-magnitude onset (10-17) plus day 22. Every other
ramp/slowramp victim is quarantined 30/30 and loses nothing. On the
challenger, u144's seq channel disappears on days 50-59 (champion
channels auth+seq(+egress_vol), challenger auth only), so the tail days
never reach 3 channels. This is the boiling-frog mechanism (Rubinstein
et al., IMC 2009): the undetected onset of a slow ramp stays in the
training set and moves the baseline.
Rule: an entity flagged ramp-suspect (source 3) whose quarantined share
of its retrain-window days is >= 0.5 after sources 1-5 gets its whole
retrain window quarantined (reason ramp_closure). Label-blind (reads
only the quarantine itself). Value 0.5 = simple majority, not tuned.
Ship criteria (label-blind gate, both the reported broad scope and off):
n_pass not lower, lost known-bad not higher, check 5 leaked stays 0,
checks 3 and 4 still PASS. Count of benign entities closed is reported.
Trial count 1.

## R6 Perimeter RULE anchor (written 16:45 PT, before any measurement)

Why: Detection recall is capped by the perimeter (0.651); 29 of the 38
missed campaigns are single-channel "lone" variants, which the
2-channel rule cannot surface by construction. The endpoint answer to
the same shape was Muse's RULE anchor (a RULE hit replaces one channel
of corroboration). Perimeter analogue: a case may surface with ONE
channel only when the 7-day window holds a RULE-family finding at
pct >= 0.999; t_surface and the >= 2 families rule are unchanged.
Measured first on the RANGE perimeter world (never the scored world).
Ship criteria (all): range precision_day >= 0.80, false_benign 0,
cases/day <= 4.0 (budget share 8), recall_campaign strictly higher,
scanner false positives not higher than the frozen gate's 13. Then the
same four holdout worlds are reported, not tuned on. Trial count 1. If
any criterion fails, nothing ships and the result is reported.

### R6 outcome (measured 16:45-16:50 PT): FAIL, not shipped
Range: recall 0.661 -> 0.780, precision 0.851 -> 0.577, cases/day 3.37
-> 5.60, scanner FP 13 -> 63, false-benign 0. P_WAF_VULN is 51 of the
anchor-only false positives.

## R7 Perimeter RULE anchor without net-channel scan rules (for the NEXT run; registered now, after seeing R6)
Rule: as R6, but P_WAF_VULN and P_TOR never anchor (internet-wide
scanning noise; they still count as findings and channels). Status:
exploratory numbers were seen on all five worlds in this run (scored
recall 0.826, precision 0.839, 3.93/day, scanner FP unchanged), so this
run CANNOT ship it. Ship criteria for the next run, on a NEW range seed
(20261132, never generated before): precision_day >= 0.75, false_benign
0, cases/day <= PERIM_DAILY_BUDGET (8) with 0 dropped by budget,
scanner FP not higher than the frozen gate on the same world, recall
strictly higher. Holdouts reported. Trial count 1.

## R8: seq stops counting as a corroborating channel (written 2026-12-02 16:55 PT, before measurement)

Why: seq_anomaly and seq_burst read the ordered event categories, which
are produced by the same events the auth, exec and egress channels
count. A case that reaches its channel count only through seq may be one
observation counted twice. Measured in the shipped v10 scored run: 48 of
258 cases need seq to reach their channel count; 18 of those 48 are
known-bad (0.375, against 0.601 overall).

Change: add "seq" to detectors.NON_CORROBORATING (seq findings still add
risk and still explain; they stop counting as a channel). Nothing else.

Decision world: range seed 20261131 (scored world reported, never used
to decide). Ship criteria, all required: precision_day higher than v10;
recall_entity not lower by more than 0.02; false-benign 0; cases/day
within budget. Because MIN_CHANNELS and CHANNEL_MIN_PCT were range-tuned
with seq counting, shipping also requires a re-run of the range grid
with seq excluded and the frozen values still winning. Not shippable
this run: tonight's numbers are exploratory, the decision is the next
run's.

R8 outcome (exploratory, same night): FAIL. Range: precision_day 0.596 -> 0.617 (met), recall_entity 0.867 -> 0.836 (drop 0.031, criterion 0.02, not met), cases/day 9.73 -> 8.43, false-benign 0. Scored world 0.855 -> 0.812 recall, 0.601 -> 0.648 precision; holdouts recall 0.878/0.873/0.848 -> 0.811/0.830/0.829, precision 0.564/0.543/0.554 -> 0.604/0.618/0.549. Not shipped. Next proposal (R9): keep seq as a channel but give it a category-level ancestry, so a seq burst made of logon_fail events cannot corroborate auth, while a burst of other categories still can.

## R9: category-level ancestry for the seq channel (written 2026-12-02 16:57 PT, before measurement)

Change (cfg.seq_category_ancestry, default OFF): each seq finding carries
the channels that own the event categories in its scored window
(seq_burst: the best 8-transition window; seq_anomaly: the whole day),
via detectors.CATEGORY_CHANNEL. In entity_risk, seq counts as a
corroborating channel only if at least one qualifying seq finding
(pct >= channel_min_pct) has a window channel not already in the set.
A burst of logon_fail events therefore cannot corroborate auth.

Decision world: range seed 20261131. Ship criteria, all required:
precision_day higher than v10 (0.596); recall_entity not lower than
v10 by more than 0.02 (floor 0.847); false-benign 0; cases/day within
budget; and, before default ON, the range grid re-run with the flag on
and the frozen MIN_CHANNELS / CHANNEL_MIN_PCT still winning. Holdouts
and the scored world are reported, never used to decide. Tonight's run
is exploratory unless every criterion including the grid re-run passes.

R9 outcome (exploratory, same night): NO EFFECT. 0 cases changed on all 5 worlds (range 292 cases, precision 0.596, recall 0.867 in both arms). Reason found by inspection: every seq window also holds ordinary categories (cloud_api, exec, file_read) whose channels did not fire, so the "a category whose channel is not already counted" test always passes. Also found: the (auth, seq) two-channel cases surface through the near-miss path, not the channel count. Flag stays OFF. A useful version needs "a category that is itself unusual for this entity", which is a new detector, not an ancestry rule; deferred.

## R10: source-keyed spray detector (written 2026-12-02 17:26 PT, for the NEXT run; nothing measured on any synthetic world)

Why: spray recall is 0/6 with every detector on. Measured on the public
loghub OpenSSH_2k log: one source failed against 28 accounts (80
failures), another 10 accounts (287); Umbra's user-keyed entities split
each into many small entity-days. ocsf.auth_to_perimeter() now produces
per (net:/24, day) auth_fail, auth_accounts, auth_success. Not scored.

Change for the next run: the generator writes a source /24 on every
failed logon (benign and spray), and a perimeter detector P_AUTH_SPRAY on
the dns_auth channel reads auth_accounts (percentile against the
perimeter baseline, same machinery as the other P_ detectors). Its
corroboration is the perimeter rule as it stands (no new exception).

Ship criteria on range seed 20261131 (decision world), all required:
spray campaign recall > 0 (from 0/6); perimeter precision_day not lower
by more than 0.02; false-benign 0; perimeter cases/day <= 8 with 0
dropped by budget; benign /24s with auth_accounts >= 10 reported. Scored
world and holdouts reported, never used to decide. Trial count 1. If the
generator change moves any existing hash, the pins are rewritten with
reasons as in section 5, none deleted.

## R11 (written Dec 2 2026 18:10 PT, before any measurement)

Hypothesis: the scored rule_cred T1003.002 pattern `\\(sam|system)\b` matches registry
subkeys (real FP on OTRF: `reg export HKLM\SYSTEM\CurrentControlSet\Control\Winlogon\Notifications`).
Change: match `reg save|export` only when the key is a hive root, i.e. `HKLM\(SAM|SYSTEM|SECURITY)`
followed by whitespace, quote or end of string.
Pass criteria (all must hold): (1) the OTRF SAM dump capture still fires; (2) the Winlogon
Notifications export no longer fires; (3) scored synthetic results hash and endpoint recall
unchanged, or any change explained case by case. Fail if (1) is lost.
Run: 3 AM Dec 3, seed set unchanged.

# HANDOFF-NOTES (Claude Opus 5.5, from Dec 3 2026 evening PT)

Running log of what changed, why, what was measured, what is left. No em dashes.

## Environment

Windows 11, Python 3.12.5, numpy 2.5.5, scikit-learn 1.9.1 (same numpy and
sklearn as v13; Python differs from Muse's 3.13.18). Working tree is a local
git repo (local only) so every change has a diff.

## Step 1: reproduce v13

(pending: tests and two validation runs)

## Step 2: label-leakage audit (measured, scored world, before any change)

Concern: core scoring code reads generator ground truth in three places:
Baselines.fit(exclude_known_bad=True) (features.py:207), the DetectorBank
calibration reference (detectors.py:496, :523), and triage.injection_flag
OR-ing rec.injection (triage.py:200). A deployed system has none of these.

Measured census (tools_local/label_census.py, injection_census.py, outside
the tree):
- Known-bad days in train window 0 to 29: 0 (all 251 are in test days 30
  to 59). So the baseline and calibration exclusions remove nothing on the
  scored path. No inflation from them on the scored world.
- Injection: 26 injected days, all known-bad; the injection regex alone
  catches 26 of 26, 0 hits on other days. The rec.injection OR is a no-op
  on this world.
- Gap this exposes: the main world never places an attacker inside the
  baseline window (poisoning). Only the retrain blind arm tests that.
- New limit: 7 known-bad days carry a forged benign reason
  (sanctioned_travel 3, scheduled_job 3, change_ticket 1); verify_reason
  accepts 6 of 7. False-benign stays 0 because auto-clear is OFF and the
  residual-risk path holds, not because the verifier rejects them.
  new_joiner is accepted unconditionally.

Action: labels come out of the core during the split (P-LABELFREE in
PREREG-v14.md, sha256 fb4117b0...).

## Step 1: reproduce v13 (measured on this machine)

- 128/128 files match MANIFEST.sha256 byte for byte.
- Tests: 305 passed (257.6 s).
- Validation runs 1 and 2 on the unchanged v13 tree: identical results
  hash 937d19e74a167c2549acffab34e10070245ba6eaa2ff0e8f330524654996d165.
  Every scorecard number equals Muse's v13 except Efficiency (100.0 here
  vs 57.0; wall clock only, excluded from the hash). Rerun grid hash
  acce7c94... equals Muse's. Overall 0.0 (Determinism, stale grid pin),
  as Muse reported.
- FINDING: the results hash is NOT Muse's af49f4cc.... Same tree, same
  numpy 2.5.5 and scikit-learn 1.9.1; this machine is Windows 11 with
  Python 3.12.5, Muse's is Linux with Python 3.13. Determinism holds on
  one machine (runs 1 and 2 identical); byte identity does not hold
  across platforms. Every human-readable number matches, so the
  difference is in full-precision values or ordering somewhere in the
  hashed output. Being isolated (Linux 3.13 container run, see below).
  This matters for the replay contract: an auditor replaying on other
  hardware must get the same bytes, or the contract must say which
  outputs are canonicalized (rounded) before hashing.

## Step 4 (in progress): core / harness split (branch `split`, worktree ../dev)

Done so far (Stage A, behaviour-preserving by construction):
- New package code/umbra_core (the product). Moved with git mv: config,
  records (new), attack_ids(+json), coverage_maps, lsass_tool, features,
  detectors, multiday, catseq, logging_channel, quarantine, risk, triage,
  soar, signals, source_map, ocsf, infer, agnostic, stream, perimeter,
  exec_cred, impair, cov1517, pipeline (new), samples/.
- Mixed modules split: exec_cred, impair, cov1517 (content in core, world
  builders/twin tests/measure in harness), perimeter (detectors, scoring,
  span cases, explain in core; world generator, backtest, tuning in
  harness), signals (bus in core; comms-spec measurements and
  retract_audit in harness).
- DayRecord moved to umbra_core/records.py WITHOUT the six ground-truth
  fields (known_bad, attack_type, injection, evtx_tampered,
  recon_deleted_pre_forward, fwd_lag_s); the harness subclass
  umbra_val.generate.DayRecord adds them. Same for PRec (perimeter) and
  EntityCase (risk).
- Core label reads replaced by an explicit input, confirmed_bad: the
  (entity, day) keys an analyst confirmed malicious (Baselines.fit,
  DetectorBank.fit and its calibration reference, GapModel.fit,
  build_quarantine, required_quarantine_set, pipeline.score_all).
  triage.injection_flag no longer ORs the injection label.
- Harness wrappers keep the old names and supply the label-derived set
  (umbra_val/labels.py), so every pre-v14 caller keeps oracle behaviour.
- signals.build_bus takes degraded_days (collector health) instead of
  importing the synthetic COLLECTOR_OUTAGE_DAY; harness wrapper passes it.
- score_all moved to umbra_core/pipeline.py; umbra_val.validate.score_all
  is a wrapper that passes labels and labels the returned cases.
- umbra_val/__init__.py aliases the pure core modules under their old
  names (umbra_val.config IS umbra_core.config), so tests and tools are
  unchanged.
- FIX (found by the boundary test): perimeter.py imported
  umbra_val.config inside try/except and silently fell back to
  PERIMETER_RULE_ANCHOR_POSITIVE = False on ImportError, while the
  config value is True. A config value must never fall back silently;
  now a direct import that fails loudly.
- New tests/test_core_boundary.py (4 tests): AST check that core imports
  no harness module; importing every core module in a fresh process
  loads no umbra_val module; AST check that core reads no label field;
  core record types carry no label field.
- Disclosure: PREREG-v14 listed P-LABELFREE before P-SPLIT. They run in
  the other order (split first, with oracle behaviour preserved, so its
  hash criterion is exact; then the label-free main path). Criteria
  unchanged.

## FINDING (Dec 3): no core path from OCSF events to the endpoint engine

There are three detection engines: endpoint (DayRecord per user-day,
detectors.py + pipeline.score_all; most detectors and the scored recall),
perimeter (PRec per net/dom/acct/host-day, perimeter.py), and agnostic
(raw OCSF events with declared field needs, agnostic.py). The agnostic
and perimeter engines can be fed from parsed events (agnostic directly,
perimeter via ocsf.web_to_perimeter / auth_to_perimeter). The endpoint
engine cannot: ocsf.aggregate yields per (user, ISO date) COUNTS only,
and nothing in the code builds a full DayRecord (integer day index,
enrichment, first-seen flags, notable process / cmdline / destination /
api, category sequence, LOGGING-channel receipt fields). The only raw
path, tools/diag/raw_e2e.py, overwrites 14 count fields on generator
records and keeps the rest from the generator. The v13 AGNOSTIC failure
(5666 disagreements) is this gap.

Plan: Stage D of the split adds umbra_core/assemble.py (OCSF events +
entity context + registries -> DayRecords, first-seen state carried
deterministically day by day), validated by field-by-field parity and
backtest parity against the generator through an extended raw renderer.
Pre-registered before measuring (PREREG-v14 addendum).

## Step 1 addendum: the hash mismatch is NOT a platform difference

The unchanged v13 tree in a Linux / Python 3.13.18 container (numpy 2.5.5,
scikit-learn 1.9.1, python:3.13-slim) gives results hash 937d19e7..., the
same as Windows / Python 3.12.5. So the code is byte-identical across
these platforms, and the shipped tree does not reproduce Muse's reported
af49f4cc.... Something in Muse's run differed from the shipped files: an
unshipped file (run.py reads umbra_val/realdata/OpenSSH_2k.log by default
when present), an environment variable (UMBRA_REAL_OPENSSH), or a final
edit not in the package. ACTION for Moses / Muse: send Muse's v13
results.json; diffing it against runs/v13_run1_results.json settles it.

## Step 3: re-freeze (P-REFREEZE failed, P-REFREEZE-2 passed)

- P-REFREEZE (RANGE_GRID_HASH only): criterion 1 passed (acce7c94... on
  four runs including Linux); criterion 2 FAILED: Determinism stayed 0.0.
  range_tuning_replay also requires the near-miss and adjacency grid hashes,
  and both were already stale on v13 (the v13 report named only the range
  pin). Reverted per the falsifier.
- P-REFREEZE-2 (PREREG-v14-ADDENDUM-2, sha256 98ceb4f3..., written after
  the failure and says so): all three pins re-pinned (range acce7c94...,
  near-miss 0893dffd..., adjacency 9f1e92ce...), old values in the
  comments, no tuned value changed. Two full runs: identical results hash
  200bf41bd425b432e114d02c463f2933d93963b315c40d2de8673f926dc37c7a,
  Determinism / replay 100 (all 11 checks), every other category identical
  to v13 (Efficiency is wall clock: 100.0 / 99.5). OVERALL 67.2 (weakest:
  Coverage 67.2). Test suite 309 passed (the hash-pin test in tests/test_ws_p34.py updated to the new pins, as v10 did; disclosed).

## Stage C: pluggable LLM provider (measured)

triage_case(llm=...) and pipeline / api pass-through. Code builds the
bundle (size capped, attacker-controllable strings wrapped as untrusted,
code verdict omitted), validates the answer's enums, and maps any provider
exception or schema violation to an "error" outcome that the existing
conformance check escalates. Default llm=None is the deterministic stand-in:
api output hash d1b7d56a... before and after. Measured on the scored world
with hostile providers (always "benign_explained", garbage enums, raising
exceptions, abstaining): 0 verdict downgrades, risk unchanged on all 288
cases, all escalated to a human. RecordReplayLLM: 466 recorded calls replay
byte-identical with 0 misses; a replay miss fails closed (refused).

## Stage D: OCSF events -> endpoint engine (assemble.py)

- New umbra_core/assemble.py: the only path from the declared input (OCSF
  events) to the endpoint engine. Rules in its docstring (Monday epoch,
  history-rarest notable values with intel priority, history-based
  first-seen flags, registry lookups, catseq sequences, source-health feed).
- New DayRecord field cmdline_seen_before (None on generator records, so
  synthetic outputs are unchanged). Fixes a latent real-data bug:
  _cmdline_first_seen treated any command line not shaped
  "{process} --user {user}" as first-seen, i.e. every real command line.
- api.DEFAULT_BASE_DATE is now 2026-11-02 (a Monday); the old epoch
  2026-11-01 is a Sunday, so calendar weekdays disagreed with the core's
  day % 7 < 5 weekday rule.
- P-ASSEMBLE trial 1 FAILED (field parity 5496 disagreements in 12 of 36
  fields; recall_entity 0.855 -> 0.770; order independence passed).
  Diagnostic ablation: the whole recall loss was the LOGGING channel (no
  source-health evidence on assembled records). The notable-value picks
  and event-derived category sequences cost precision, not recall.
- P-ASSEMBLE-2 (PREREG-v14-ADDENDUM-3, sha256 560999a0..., written after
  the ablation and says so): explicit source-health input. PASSED:
  recall_entity 0.879 (generator records 0.855), precision_day 0.480
  (generator 0.538), recall_day 0.629, false-benign 0, 10.97 cases/day,
  order independent 3/3, logging-field parity 0. Records:
  tools/assemble_parity_trial{1,2}.json, tools/diag/assemble_ablation_1.json.
- Remaining field disagreements are design facts, not bugs, and go in
  INTEGRATION.md measured limits: (a) the generator draws one random
  dest_host / process / api / egress value per day, events carry many, so
  the "notable" pick is a rule, not a recovery; (b) change_tickets are
  keyed (host, day), so one ticket covers every user on that host that day
  (real ticket systems name the implementer: key it (entity, host, day));
  (c) the generator's archive_process flag and archive_events count are
  set by different rules.
- api.detect_events: assemble -> endpoint engine, plus the agnostic engine
  on the same events (only the detectors the events support), merged into
  one RunOutputV1. Agnostic findings carry pct 1.0 (frozen threshold
  crossed) and the detector score in raw.

## Stage C/D playbooks (P-PLAYBOOK, measured on the scored world)

288 cases: P0 on all 288, P1 on 19, P2 on 24, P3 on 8. 0 Tier 2 actions.
Tier 1: 70 out-of-band approval gated, 24 standing pre-approval (P2
isolate_workstation). DISCLOSURE: the P-PLAYBOOK invariant "0 Tier 1
actions without an approval gate" was written without noticing that P2's
isolate_workstation is a documented standing pre-approval in soar.py
(ransomware speed). It is represented truthfully (approval_basis
"standing_pre_approval", listed in response.STANDING_PRE_APPROVALS) and
the invariant is reported as holding except that one documented step.
FOR MOSES: auto-isolation of workstations on a mass-encryption signal is a
policy decision; confirm it or remove it from STANDING_PRE_APPROVALS.
P3 matches the detector rule_log_clear (technique read from the registry),
because technique alone (T1685) would also match rule_impair_defense.

## P-LABELFREE stage B (PREREG-v14.md): FALSIFIER FIRED, label-free ships

Harness default switched to label-free (umbra_val/labels.ORACLE_BY_DEFAULT
= False); oracle labels passed explicitly only to validate._retrain_runs
(the gate's oracle row) and the generator's own canary re-pass. Before
(tree 9296f8c) results hash 6318bacc..., after (5f12e4b) 1cfa84c2...:
the hash MOVED, so the falsifier fired. Localised (tools/labelfree/
section_diff.txt): every scored number, the holdouts, every depth world
and the whole scorecard are IDENTICAL (overall 71.5 both). Only
label-dependent sections moved:
- replay (retrain on days 10-39, which contain attack days 30-39):
  cases under the new baseline 196 -> 166, cases lost by the version
  change 43 -> 60, gained 24 -> 11. With oracle labels the attacks were
  silently excluded from the new baseline; label-free, as in production,
  the baseline absorbs unconfirmed attacks and loses detections. This is
  the poisoning risk the quarantine and the label-blind retrain gate
  exist for, and why retrain promotion needs a recorded human approval.
- retrain gates, check 5 "required" quarantine set 741 -> 683 (without
  labels it can only hold analyst-known days); verdicts unchanged.
Per the prereg the label-free version ships; these are the honest numbers.

## P-WATCHLIST (PREREG-v14-ADDENDUM-7, sha256 165a2a4e...): criteria 1-3 PASS

RunOutputV1.watchlist (schema 1.1.0) exports the near-miss shadow queue.
Scored world through the API: cases identical (canonical sha 76a3b52b...
before and after, schema string normalised, disclosed); watchlist 178
entity-days, 5.93/day, 60 known-bad, precision 0.337 (above the 0.30
target), 60 of the 96 attack days that never became a case; 0 overlap
with cases, 0 actions, 0 invalid. Why those days do not surface
(tools/diag/surfacing_diag.py): the gate needs >= 3 INDEPENDENT channels
at pct >= 0.99, and "multi" (Isolation Forest) never counts; e.g. a spray
day at risk 317 is one signal (failed logons) seen by VOL, PEER, MULTI
and SEQ, so 2 effective channels. Held back by design; now visible as a
lower-priority queue instead of being dropped.

## Credential Access depth: NOT ATTEMPTED (safety stop)

The drafting subagent for Credential Access content was stopped by a
safety classifier while writing the table; nothing was written. Not
retried in another form (same precedent as v13 COV18). Credential Access
stays 8/50 pairs. Its ID research is kept: 42 in-scope subs after
T1003.001-.008 (T1557.x, T1110.x, T1555.x, T1606.x, T1056.x, T1556.x,
T1558.x, T1552.x).

## Step 5a: P-DEPTH4, sub-technique depth for the four zero-coverage tactics

PREREG-v14-ADDENDUM-4 (sha256 9230c69d...). Before: Discovery 0/15,
Lateral Movement 0/14, Collection 0/24, Impact 0/18 pairs.

Content (umbra_core/depth4.py): 54 subs claimed for measurement
(Discovery 12, Lateral Movement 12, Collection 20, Impact 10), 139
variants, 111 benign twins; 17 subs SKIPPED with a written reason (cannot
be seen in one command line with a low false-positive pattern: e.g.
T1550.004 cookie reuse, T1056.004 API hooking, T1565.x data manipulation,
T1496.003 SMS pumping). Drafted per tactic by four subagents from public
detection content (SigmaHQ, Atomic Red Team, ATT&CK procedures), then
reviewed here line by line. Review decisions, all BEFORE any world
measurement:
- T1496.004 moved to SKIPPED: the drafted Bedrock invocation-logging
  deletion is defense impairment, not resource hijacking.
- T1518.002 vendor-sweep regex anchored to PowerShell.
- A behavioural flag-order scan (tools/depth4_drafts/flag_first_scan.py)
  found 28 regexes that missed VALID, common command forms because a
  `\s.*\s` construction consumed the only space ("rar a -hpX ...",
  "7z a -pX ...", "zip -P x ...", "psexec -accepteula \\h -u -p",
  "aws --profile p iam list-users", "scp /tmp/.x u@h:/tmp/",
  "wmic /node:h useraccount get", reg /d before /v, and more). All
  rewritten as order-independent lookaheads; 25 order-variant forms
  pinned as tests. Remaining scan flags were checked one by one and are
  invalid command forms (flags before a subcommand that must come first,
  values split from their flags, quoted strings broken).
- A mangled regex escape (\b written as a backspace byte by a shell
  heredoc) made two rules silently unmatchable; caught by the pinned
  forms, fixed, and guarded by a test that no pattern contains a control
  character.
- Two twins added (unzip -P extraction; Domain Admins /add).

Harness finding (disclosed): the first world measurement planted only 87
of 139 variants and 4 of 111 twins, silently. One world of ~35 clean
entities cannot host 250 plantings at the 8-day spacing the impair
design uses. Fix: worlds planned per (tactic, part) with at most 40
variant + twin rows each (9 worlds), and any row that cannot be placed
now RAISES. The twin test therefore spans 14 worlds (scored, 3 holdouts,
range, 9 depth4 worlds), stricter than the 6 the prereg named.

Measured (trial 2, tools: runs/depth4_measure_2.json):
- 139/139 variants placed; fired 139, surfaced 138, C3 138.
- 111/111 twins planted; 0 benign fires in all 14 worlds; drop rule
  dropped nothing; no cross-fire with exec_cred / impair / cov1517 in
  either direction.
- 54/54 subs CLAIMED: Discovery 12, Lateral Movement 12, Collection 20,
  Impact 10. The one non-surfaced variant: T1021.004 plink_pw_batch
  (fired, did not surface; the sub is claimed via its other variants).
- Scored world: the four rules fire on 0 records (benign and attack), so
  the scored backtest is unchanged by construction (measured in the full run: 288 cases, precision_day 0.538, recall_entity 0.855, recall_day 0.618, false-benign 0, identical to the P-REFREEZE-2 run; range grid hashes all identical, no re-pin needed).
- Depth4 world backtests: false-benign 0 on all 9; 10.8 to 13.2
  cases/day (budget 25).
- No-bundle ablation (the honest companion): all 139 variants still
  FIRE, but only 19 surface (C3 14, 14 claims) without the synthetic
  corroboration bundle. These rules corroborate; they do not open a case
  alone (not anchor-qualifying, min 3 channels). A coverage claim here
  means "fires reliably and contributes evidence", not "detects alone".
- Evasion table: 6 documented evasions, all as predicted
  (net user /domain /y, caret obfuscation, renamed AdFind, renamed
  Rubeus, 7z -p with a space, xmrig with a config file).
- Scorecard: full run 1 (hash 03c43dd3...): Coverage 67.2 -> 71.5 (pairs 212 -> 266 of 618; Discovery 12/15, Lateral Movement 12/14, Collection 20/24, Impact 10/18), overall 67.2 -> 71.5, weakest Coverage; Determinism 100 with the new depth4_identical_rerun check; 626 tests pass; run 2: see below.

Also wired: onboarding (ocsf.sub_pairs_by_detector) reports the depth4
pairs per source, and the raw rule pass (ocsf.rule_pass) runs them on the
canonicalised and the decoded command line. FINDING (not fixed): the
onboarding rule pass canonicalises command lines (carets, -enc decoding)
but the scored endpoint path matches the raw rec.cmdline, so caret
obfuscation evades the scored path only. Listed for the next run.

## FINDING: dead ATT&CK ids in the agnostic engine (P-ATTACKIDS)

An AST scan of all 858 ATT&CK-id string literals in umbra_core found 4
dead in v19.2, all in agnostic.py: T1562.004 (x2), T1562.008, T1562.001.
Successors from the bundle: T1686, T1685.002, T1685. Pre-registered in
PREREG-v14-ADDENDUM-5 (sha256 b14e7d5c...). Trial 1 FIRED ITS FALSIFIER: recall moved on github (0.9 -> 0.6) and netdev (1.0 -> 0.75) because 6 ground-truth label rows in umbra_val/sources_synth.py carried the same dead ids; the detectors still fired on every planted attack. ADDENDUM-6 (sha256 a2479ca5..., written after the failure and saying so) moved the labels to the successors too and extended the AST guard to umbra_val. Trial 2: every per-source number identical to before (recall, precision, cases, findings, detectors on/off, mapping hashes, which attacks fired and surfaced); only the ATT&CK labels changed. tests/test_v14_attack_ids_live.py (3 tests).

## FINDING: agnostic precision 0.727 is planted bait, not a bug

Log-source agnostic (72.7) is the min over 5 synthetic unknown-format
sources. The 3 false-positive cases on fortigate and vpcflow (the same
world rendered two ways) are the generator's own "hard benign,
realistic false-positive bait": a legitimate 700 MB upload to a new
vendor FTP (NET_EXFIL), a personal app heartbeat every 90 s to a unique
IP (NET_BEACON), a developer's one-off nmap of a lab box (NET_VSCAN). The
true twins (daily authorised scanner, nightly backup, fleet monitoring
heartbeat) correctly do NOT fire. Not tuned: separating the bait needs
context (a change ticket, an asset tag), which is triage's job. Gap: the
agnostic engine's cases get no triage verdict in api.detect_events.

## FINDING: CRLF line endings introduced by v14 scripts (fixed)

pathlib.write_text on Windows writes CRLF. 37 files (plus 2 mixed) edited
by v14 scripts were committed with CRLF while the v13 tree is LF. Python
reads both, so no test or hash showed it, but every affected file's
sha256 differed from a Linux checkout. Normalised to LF in one
behaviour-neutral commit (diff with --ignore-cr-at-eol is empty for all
source), .gitattributes (text=auto eol=lf) added, and every edit script
now writes newline="
". results.json and ui_data.json, swept into one
commit by mistake, are untracked and ignored.

## api.onboard_source (built; it was promised in api.py but missing)

One sample -> SourceManifestV1 across all three engines: every detector
with runnable and the missing class or attribute, agents on/off,
claimable pairs. Unknown formats need infer's mapping plus its sha256 as
approval; an edited mapping is refused. 79 tests over the 15 samples.
Measured on the samples: win_events.xml 52 endpoint detectors runnable,
196 claimable pairs; zeek_dns 0 endpoint, perimeter only; CloudTrail /
GCP / Okta API and identity detectors only.

## P-REALSSH: the first real log (PASSED)

loghub OpenSSH_2k.log (LogPAI loghub, public research dataset), 1999
lines, sha256 1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f,
fetched from https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
(not redistributed in the package). real_openssh_agrees True: the inferred
mapping path (format never seen, roles inferred) and the hand parser give
the same 6 findings: AUTH_BRUTE on root and AUTH_SPRAY from
103.99.0.0/24, 183.62.140.0/24 and 187.141.143.0/24. Unparsed lines: hand
984, inferred 1408 (non-authentication sshd lines); detections agree
regardless. The inferred mapping flags msg.uid for human review (name and
values disagree), as designed.

## P-LABELFREE follow-up (correction to my own change)

The label-free default was also applied to required_quarantine_set, which
is a MEASUREMENT (the set a quarantine must cover, against the truth), not
a production path. That weakened retrain-gate check 5 (required 741 ->
683) and broke two tests whose premise is "given confirmed days". Fixed:
the harness wrapper umbra_val.quarantine.required_quarantine_set defaults
to the labels again (documented as measurement-only); build_quarantine,
which the system uses to protect its own retrain, stays label-free;
tests/test_validation.py passes the confirmed set explicitly. The
label-free "after" hash 1cfa84c2... is superseded; the replay finding
(196 -> 166 cases under a retrained baseline with unconfirmed attacks in
the window) stands, it is a production-like path.

## P-CMDNORM (PREREG-v14-ADDENDUM-9, sha256 f66d5c4b...)

Finding (code reading): rules anchored at an executable name miss real
Windows telemetry, which writes argv0 as a quoted full path; only the
onboarding rule pass canonicalised it, and the v14 assembler stored the
raw cmd_line, so detect_events would have missed most anchored rules on
real 4688 / Sysmon 1 logs. Caret escapes were removed only inside impair.
Change: umbra_core/cmdline.py; exec_cred, depth4, impair, the lsass tool
pattern and the onboarding rule pass match the union over raw,
normalised (bare argv0, carets removed) and decoded (-EncodedCommand)
views. Raw is always included, so no existing match can be lost.
Measured (tools/cmdnorm_world_check.py, tools/cmdnorm_match_diff.py):
41 records across all worlds have a non-raw view (attack days only:
"powershell -enc ..." fileless variants and C:\Users\...\svchost.exe
masquerade); exactly 1 record changes any rule output: the C2 depth
world's planted plink -pw -R day now also fires Lateral Movement
T1021.004 (correct dual attribution, allow-listed in the content test).
No benign record changes in any world. Criterion 2 (identical hash)
therefore FAILS narrowly (that one depth-world section moves); per the
falsifier clause the change ships because no twin fires anywhere.
Criterion 1: 373 content and view tests pass; the evasion table now
shows caret and quoted-full-path forms FIRE (net us^er /domain was a
documented evasion, now closed).

## Source hygiene guard

tests/test_v14_source_hygiene.py: every .py in umbra_core, umbra_val,
tests, tools (132 files) compiles with SyntaxWarning as an error and has
no CR byte and no control byte except tab and newline. Three silent bugs
this session (a backspace byte for \b, "\net.exe" turning into a newline,
CRLF from pathlib on Windows) are this class; all 132 files pass.
P-CMDNORM follow-up: once the matchers decoded -enc themselves, the
onboarding rule pass reported an encoded lsass dump twice (once untagged,
losing its provenance). A decode flag on the shared views (default True,
so the scored path is unchanged) lets the rule pass attribute each hit to
the plain text or to the decoded text, never both. The v10 onboarding test
that pins this (exactly one "(decoded -enc)" hit) caught it.

## v14 release (final code commit 5639cf3)

Two full validations on Windows 11 / Python 3.12.5 and one in a Linux /
Python 3.13.18 container, all with UMBRA_REAL_OPENSSH set (loghub
OpenSSH_2k.log): identical results hash
65916fb8272ae3781fd919c333838885f5f0ca6b7da37c67836ea71a79351713.
Overall 72.7 (weakest: Coverage and Log-source agnostic, tied at 72.7);
Detection recall 82.6, False-benign 100, Case budget 100, Determinism 100,
Precision 100, Adversarial 100, Auto-clear safety 100. Full suite: 1211
passed, 0 failed. Coverage 280/618 pairs (v13: 212). No-bundle ablation on
the final code: 171/171 depth variants fire, 24 surface without the
synthetic corroboration. The code PDF round trip (tools/code_pdf.py) and
the manifest verify step run inside the packaging script on a fresh unzip.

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
2. DONE in v14.1 (below): perimeter engine behind api.detect_events.
3. DONE in v14.1 (below): triage verdicts for agnostic-engine cases.
4. Single-signal attacks held back by the corroboration gate (spray,
   persistence, low-and-slow exfil): now on the watchlist; a pre-registered
   per-signal policy could promote some of them.
5. The v13 hash question (ask Muse for results.json).

## v14.1: the perimeter engine behind api.detect_events (Moses: "wire the perimeter engine into detect_events")

P-ORGPROFILE (PREREG-v14-ADDENDUM-10, sha256 a6e9b60c...). The org's
brands, domains and executive names were module constants of the fictional
"umbracorp"; they are now an input, OrgProfile, carried in the world
(default SYNTHETIC_ORG). The train / total day counts also come from the
world. Disclosed in the prereg: the perimeter hash was compared on four
seeds before it was written (identical). Criterion: the full validation
reproduces 65916fb8...; it did (overall 72.7). PASS.

P-PERIMWIRE (ADDENDUM-10 + ADDENDUM-11 sha256 089e525f..., both written
before the first parity run; the rule module umbra_core/perim_assemble.py
was committed with them). Events -> PRec world: vocabulary, routing to
the five actor kinds, every feature, first-seen with warm-up, tie rules,
three statistics at 0.001 resolution. Streaming PerimeterAssembler because
the scored world renders to ~5.1M events (one per distinct DNS name) and
this machine had 4.8 GB free.

Input-data finding, BEFORE measuring: the generator draws counts
independently, so 1085 records of the scored world are impossible as
events (852 with more 404s than requests; 222 hosts with more distinct
names under one parent than queries, a field no detector reads; a few
NX > queries, PTR > queries, unknown > RCPT). Pre-registered projection P
raises the superset; reported cost: none (identical backtests on all four
worlds).

Trial 1: ABORTED in the renderer (harness), before any comparison: a
1-visit malvertising record carried ad_redirect and a dual-use tool, which
the renderer put on two requests. Fixed; then a render-only pass rendered
every record of all four worlds without error.
Trial 2: all four criteria PASS. (1) field parity: 0 disagreements on
every record and every engine-read feature and attribute, four worlds of
about 5.1M events each (4 issuer values per world sit on records with no
CT entry, unreadable by the engine, reported as ADDENDUM-11 says).
(2) score_findings / build_cases / explain identical. (3) identical under
3 whole-input permutations of days 25-34, and every day of every world was
fed in a seeded within-day permutation. (4) api.detect_events on the
rendered scored world (through the streaming assembler): 118/118 cases
equal, identical output hash for two event orders, every case passes
validate_case; verdicts 98 suspicious, 18 malicious, 2 benign_explained;
surfaced 90 perimeter_span, 28 rule_anchor.
Records: code/tools/perim_parity_result.json, perim_api_parity_result.json.

Bugs found while wiring:
- brand_similarity compared the homoglyph skeleton of a candidate against
  the RAW brand: any brand containing k, 0, 1, 3, 4, rn or vv never matched
  a look-alike (since v7). Fixed skeleton to skeleton; the synthetic brands
  are their own skeletons (tested), so no synthetic number moves.
- api.detect_events([]) crashed in the isolation forest. An input with no
  endpoint records now skips the endpoint engine (engines_run says so).
- Onboarding could never turn on the mail or CT perimeter detectors (their
  feed names were not produced by any event); ocsf.profile now names them
  from classes 4009 / 999001 / 999002 (no existing source emits those, so
  no measured number moves).

New public API: api.detect_perimeter, detect_events(perimeter=,
perimeter_events=), perim_assemble.{PerimeterInputs, ServiceCatalog,
DEFAULT_CATALOG, PerimeterAssembler, assemble_perimeter}, OrgProfile.
Tests: tests/test_v14_perimwire.py (36). The INTEGRATION quick start check
now runs both perimeter entry points (52715 events, 70 cases, identical).

Not shown (INTEGRATION.md 5e says so): that the synthetic perimeter
accuracy holds on real traffic; the DGA heuristic, label entropy and beacon
regularity definitions are frozen but unmeasured on real data; the
perimeter budget (8/day) and gate were tuned on the synthetic range world.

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

## v14.2: crawler fetch logs (P-CRAWLBENCH ADDENDUM-13 sha256 f9ef3ff5..., P-CRAWLFIX ADDENDUM-14 sha256 72feb1e1...)

Moses asked for a test on crawl fetch logs ("very important") and chose
realistic synthetic data. umbra_val/crawl_bench.py: one crawl per seed in
three real layouts; seeds dev 20261210, test 20261211-13.

Trial 1 (frozen code, test seeds; tools/crawl_bench_trial1_result.json):
heritrix 0 cases (0 events: infer read crawl.log as syslog); csv 558-598
cases at precision 0.0, recall 0.0 (remote_ip mapped as src_ip, "fetcher"
not a host key: every event's entity was the fetched site); jsonl 96 cases,
precision 0.292, recall 0.833 (polite crawling = beacon + novelty; internal
SSRF and cluster-API SSRF undetected). False-benign 0, API valid and
deterministic.

P-CRAWLFIX (written after reading trial 1, disclosed; fixes developed on
the dev seed only): F1 column re-read of syslog-looking logs + low-
cardinality token column as host; F2 fetcher / spider / agentid; F3
remote_ip is the destination in a client-side fetch log; F4 WEB_BEACON path
diversity; F5 WEB_INTERNAL_FANOUT; F6 WEB_CLUSTER_API (a first draft
matched a public /containers/json-guide page; restricted to loopback /
internal hosts before any test-seed run); F7 canonical_host for WEB_IMDS.
Test seeds (tools/crawl_bench_result.json): heritrix 21 cases p0.905 r1.0;
jsonl / csv 28-29 cases p0.929-0.931 r1.0; false-benign 0; API valid and
deterministic; v12 agnostic sources identical before / after. All five
criteria pass; criterion 6 (validation deterministic) is the release runs.
Predictions held: the new-RSS-feed twin stays a false positive (2 per
seed), the exponential beacon and the 12 MB drip stay missed, the hex-IP
host is caught after F7. Tests: tests/test_v14_crawlfix.py (23).

## v14.2 release (Umbra Tool)

Three validations of the release code (UMBRA_REAL_OPENSSH set): two on
Windows 11 / Python 3.12.5 and one in a Linux / Python 3.13.18 container,
numpy 2.5.5, scikit-learn 1.9.1: identical results hash
ead365d0c6c8a3e1c6a53fa1cb4537f0047ee323ccd9a36f8b0133461e25fe31, overall
72.7. Versus v14.1 (65916fb8...) the only differences are the expected
ones: the v12 crawler source now turns on WEB_INTERNAL_FANOUT and
WEB_CLUSTER_API (onboarding claims Discovery T1046 and T1613 there), and the
wall-clock Efficiency figure (79.1 and 92.6 on the two runs, excluded from
the hash). Full suite: 1306 passed, 0 failed.

Two versions from here (Moses, Dec 4): this package is Umbra Tool. Umbra
Platform is a separate deliverable (docs/PLATFORM-ARCHITECTURE.md), started
on branch "platform" from this code.

## v14.3 release (Umbra Tool)

One fix since v14.2, found by the Umbra Platform's MCP end-to-end test:
every endpoint finding, case and watchlist entry was labelled entity kind
"user", hosts and IPs included (umbra_core/api.py detect_records now passes
entity_kind(key); regression test in tests/test_v14_perimwire.py). Output
labels only: the validation hash is unchanged, as predicted.

Validation (UMBRA_REAL_OPENSSH set): Windows run 1, Windows run 2 and the
Linux / Python 3.13 container all ead365d0c6c8a3e1c6a53fa1cb4537f0047ee323ccd9a36f8b0133461e25fe31.
Full suite: 1307 passed, 0 failed.

Finding (open, inherited scorecard design): Windows run 2 scored overall
36.6 instead of 72.7 because it ran while the machine was busy; Efficiency
is wall-clock based (13.674 s / 10k records vs 5.0 s target) and the
weakest category caps the overall. The hash excludes wall clock, so
determinism is unaffected, but the headline number depends on machine
load. Fix options are listed in RESUME-HERE.md section 6.6; until one is
pre-registered, run validations on an idle machine when the overall number
matters.

## v15 (in progress): P-ALERTECON, the alert economy (PREREG-v14-ADDENDUM-16 to 22)

Why (Moses, Dec 4): "make sure for all these no matter what the module
(security, sre, etc) that we ABSOLUTELY remove FALSE POSITIVE!!! And we
implement some sort of deduplication. These agents will run through
billions of logs. It cant produce hundreds of alerts a day. Nobody is there
to triage them."

What: umbra_core/alerting.py turns all cases of a run (every engine, every
platform pack) into IncidentV1 (schema 1.2.0, RunOutputV1.incidents);
INTEGRATION.md 5g documents it. Measured by tools/alert_economy_eval.py on
the endpoint and perimeter scored worlds, the crawler benchmark (3 seeds x
3 layouts per seed set) and the reliability world, plus a combined pool on
one day axis under ONE cap. Retention is strict: an attack episode counts
only if a human was told about one of its cases (initial alert or
escalation) within the 2-day queue bound.

Version history, every one measured, failures kept (tools/alert_economy_v1x0_result.json):
- 1.0.0 (alert once per incident): FAIL. Strict retention 0.118 endpoint,
  0.019 crawler: dedup without escalation hides attacks.
- 1.1.0 (+ escalation on new technique / higher severity): endpoint 0.993
  at 1.3 alerts/day, perimeter 0.957; FAIL crawler 0.25, reliability 0.70:
  "any shared technique" campaigns chained unrelated entities, even across
  seeds.
- 1.2.0 (identical-pattern campaigns, new-entity escalation): perimeter and
  reliability pass all; FAIL endpoint criterion 3: analyst feedback
  suppressed 3 attack cases.
- 1.3.0 (suppress only what the analyst saw: entity, techniques, detectors,
  risk, severity): endpoint passes all; FAIL crawler 0.83. A harness
  episode-definition "fix" changed nothing; that diagnosis was wrong.
- 1.4.0 (recurrence after a quiet day escalates; code-verdict malicious is
  served over the cap and counted; criterion 1 restated, said plainly):
  endpoint, perimeter, reliability (12 seeds) retention 1.000; endpoint
  7.37 alert events/day vs 9.6 cases; FAIL crawler 0.87 to 0.91, combined 0.77.
- 1.5.0 (novelty per entity: a host's first credential theft re-alerts even
  if a sibling host in the campaign did it first): see the next entry.
- 1.5.0 (ADDENDUM-22): FAIL as pre-registered on crawler (0.870; fresh
  seeds 20261223-25 pooled: 0.897) and combined (0.764). Endpoint,
  perimeter, reliability (15 seeds): every criterion passes; endpoint 7.37
  alert events/day vs 9.6 cases with retention 1.000, 0 attack cases ever
  suppressed by feedback in any version since 1.3.0.
  POST-HOC (not a pass, analysed after seeing the result,
  tools/alert_economy_v150_crawler_per_fleet_posthoc.txt): each fresh
  crawler seed on its own (one fleet, three log layouts) retains 0.956,
  1.000, 0.971; every remaining miss is a same-entity, same-technique repeat
  on the next day after a served alert (the intended deduplication). The
  pooled failures come from stacking many fleets (and the same fleet
  rendered three times) into one 10-per-day queue: the combined pool has
  about 50 attack cases a day against a cap of 10.
  OPEN DECISION for Moses: when real attack volume exceeds the cap, what
  gives? Now: code-verdict malicious goes over the cap (counted), other
  attack incidents wait 2 days and expire (counted, never silent).
## v15 (in progress): P-EFFCPU, Efficiency from CPU time (PREREG-v14-ADDENDUM-15)

Why: on v14.3 Windows run 2 the overall fell to 36.6 (from 72.7) only because
another job loaded the machine: Efficiency was measured in wall-clock seconds,
and the weakest category caps the overall. Change: pipeline.score_all times the
scoring with time.process_time(); validate reports score_cpu_s and
score_cpu_s_per_10k_records; the scorecard's Efficiency time component reads the
CPU figure (target 5.0 s per 10k records unchanged); the wall-clock figures stay
in the results as information and are excluded from the results hash.

Measured (tools/effcpu_result.json): idle run Efficiency 94.6, overall
72.7; loaded run (full test suite in parallel) Efficiency 90.0,
overall 72.7; results hash ead365d0... on both (unchanged);
the suite under load: 1316 passed. All three criteria PASS.

## v15 (in progress): P-DEPTH6 Credential Access depth (PREREG-v14-ADDENDUM-21): ALL PASS

30 subs, 78 variants, 44 twins, rule_credaccess_cmd (RULE, exec, weight
1.5, not an anchor). T1557.001-.004 and T1056.001-.002 are credited from
the Collection content (same command lines; no second rule, no double
count). Skipped with reasons: T1555.002, T1606.001, T1556.004 (network
device commands: the event-level engine), T1552.008; T1056.003/.004 by
Collection. Measured (depth6_run1/run2): results hash 62333b3f... twice;
0 benign fires in every world; scored world identical (288 cases,
precision_day 0.538, recall_entity 0.855, false-benign 0); the five
existing tactics' claims, per-sub and per-variant rows identical; all 30
subs claimed; Credential Access 8/50 -> 38/50 pairs; total 280 -> 310/618;
suite 1444 passed.

## v15 (in progress): P-D6PERF regex anchoring (PREREG-v14-ADDENDUM-23)

Side effect of P-DEPTH6: scoring CPU 5.29 -> 7.0-7.2 s/10k, Efficiency
69.6/71.2 capped the overall. Cause: 11 Credential Access patterns starting
with an unanchored lookahead (re.search retries at every position).
Change: prefix "(?m)^" (exactly equivalent). Measured: (1) results hash
62333b3f... on two runs, byte-identical: PASS; (2) content tests 483 pass,
full suite see below; (3) Credential Access table 5.17x the C2 table per
command line (tools/depth6_drafts/regex_cost.py): FAIL as written. The
criterion did not scale by pattern count (78 vs 32; per pattern about 2.1x).
(4) Efficiency 82.1 / 84.3 (CPU 6.09 / 5.93 s per 10k, runs made while
other measurements loaded the machine), no longer the weakest; overall
72.7 again: PASS.
DECISION, said plainly: criterion 3 failed and the pre-registered
falsifier says revert the prefix. Not reverted, because the revert brings
back a 32x slower table (3.3 ms vs 0.10 ms per command on the profiling
string) and changes no result; the criterion was badly chosen, and that is
recorded here rather than redefined.
## P-SUSTAIN (PREREG-v14-ADDENDUM-24): FAIL, not shipped

Promote a watchlist entry when the same entity had another within 3 days
(tools/sustain_eval.py, tools/sustain_result.json). Endpoint scored world
and holdouts 20261201-03: recovered 2/29, 2/25, 3/24, 3/29 of the attack
episodes that had no case (7 to 12%, needed 25%); promoted precision 0.431,
0.448, 0.642, 0.261 vs case precision 0.538, 0.517, 0.492, 0.520 (below on
3 of 4); retention of episodes that had cases fell slightly on 3 of 4
(cap displacement). Deterministic. Persistence on the watchlist alone does
not separate attacks from benign repeat behaviour here; it would add noise
for little recall. Single-signal attacks stay on the watchlist (documented
limit). Next idea, not yet tried: technique-specific single-signal rules
(spray = many accounts, one source) rather than a generic persistence rule.

## REAL-1 baseline: OTRF Security-Datasets (PREREG-REAL-1), the first real benchmark

109 real Windows attack recordings (MIT licence, sha256-pinned in
code/realdata/otrf_manifest.json; data outside git), split dev 59 / test
50 by id hash before any data was seen. Through the product's own path
(ocsf.normalise -> api.detect_events). Result: code/tools/real1_baseline_result.json.

| measure | dev | test |
|---|---|---|
| real events normalised | 0.417 | 0.404 |
| labelled technique detected | 0.155 | 0.174 |
| ... where a detector exists | 0.243 | 0.222 |
| labelled tactic detected | 0.483 | 0.370 |
| off-label findings per recording (median) | 5 | 5 |

Findings: (1) the first real recording CRASHED detect_events (no baseline
days -> IsolationForest on an empty array); fixed, regression test. (2)
about 60% of real Windows events are not mapped (registry, file, image
load, WMI and others), so many detectors never see their input: the
biggest lever. (3) rule_masquerade is the top off-label source on real
hosts (52 dev), then NOVEL_COUNTERPARTY (49), rule_log_clear (15),
rule_cmdline_obfuscation (13). (4) gaps: T1047, T1562.002, T1033, T1082,
T1204.002, T1105 and others. The synthetic scorecard (72.7) overstated
real-world detection; fixes come from dev only, each pre-registered, judged
once on test.

## REAL-2 (PREREG-REAL-2): real-data fixes, judged once on the TEST recordings

Phase 1 (structural): every command of the day reaches the rules
(DayRecord.cmd_views; records built directly are scored as before),
masquerade compares file names (quoted argv0 parsed; a known binary is not
flagged as another), obfuscation on process command lines only, network
novelty silent without baseline days and never for multicast / the Azure
wire server, evaluator maps revoked label IDs to successors. Phase 2
(content, dev-informed): LOLBin case-insensitive with an argument gate;
impair-defence variants (wevtutil set-log redirect, Stop-Service
EventLog, command-line auditing off, MiniNt); T1047 WMI execution;
T1053.005 schtasks /tr script host or user path.
Dev: technique recall 0.155 -> 0.224 (phase 1) -> 0.379 -> 0.414.
TEST (50 recordings, once, code f71323a): technique recall 0.174 -> 0.326:
criterion 1 (>= 0.35) FAIL, narrowly, recorded not moved. Off-label
findings median 5 -> 1: criterion 2 PASS (rule_log_clear 11 recordings =
the dataset author's capture-start log clears; rule_cmdline_obfuscation 8
= Empire -enc launchers whose labels omit T1027). Criteria 3 (synthetic
regression) and 4 (suite): see the next entry. Per-recording results stay
local (never pushed: derived from real attack recordings).
Next fixes from the dev diagnosis, not yet built: parse service installs
(7045 / 4697), PowerShell 4103 Payload and 800 text, Sysmon 8 remote
threads, WMI subscriptions (5861, Sysmon 19-21), parent process; test-set
gaps point the same way (T1033, T1082, T1204.002, T1055, T1543.003).

## REAL-NET-1 baseline: CTU-13 botnet flows (vague network logs; PREREG-REAL-NET-1)

Moses (Dec 4): real logs will not scream malware; detection must come from
anomaly in vague logs. CTU-13 (5 scenarios <= 150 MB: 5, 6, 7, 11, 12;
manifest code/realdata/ctu13_manifest.json, data outside git) through
umbra_core.infer onboarding and api.detect_events.
Result: 0 events on all 5 scenarios. The onboarding refused the StartTime
column ("key name suggests the role but values disagree"): Argus / NetFlow
exports write 2011/08/16 13:51:24.049047, and infer only recognised
dash-separated dates. Safe (it flagged needs_review instead of guessing)
but a whole flow source would detect nothing until a human fixed the
mapping. Fix pre-registered as REAL-NET-2.
## REAL-3 verdict (PREREG-REAL-3, code 237ac72): FAIL, nothing parsed

Splunk attack_data (120 datasets, 144 files; 2 refused by the local
antivirus): 0 events from all 118 available datasets. The parser
recognises the Windows XML format but its namespace stripper only matched
xmlns="..." (double quotes); Splunk and many shippers write xmlns='...',
so root.find("System") was None on every line. A whole class of Windows
exports was invisible. Criterion 1 (Splunk recall >= 0.30) FAIL; the run
revealed parse counts only (0), no detection result. Fix: REAL-4.

## REAL-4 verdict (PREREG-REAL-4, code 5db697e): criteria 1 and 2 FAIL, 3 PASS

Splunk attack_data with the quote-agnostic XML namespace fix: datasets
producing events 105/118 = 89.0% (bar 90%: FAIL by one dataset);
technique recall 0.124 (bar 0.30: FAIL); off-label findings median 0
(PASS). Hits: T1053, T1003, T1027, T1047, T1036. Misses dominated by T1021
remote services (23 datasets: lateral movement that looks like normal
logons; detectable only against history, which these short captures do
not have), T1036 (17), T1059 (11). This is Moses's point in numbers: most
real attacks are quiet and need per-entity history; the history-based
benchmark (LANL) is the priority. Criterion 4 (OTRF test, synthetic,
suite) before any merge.

## Merged state (Dec 4): REAL-2/2B + REAL-3/4 + P-STREAM + REAL-NET onboarding + re-freeze

OTRF TEST on the merged code: technique recall 0.326 (not below REAL-2:
REAL-4 criterion 4, OTRF part, PASS), off-label median 1, parse rate
0.404 -> 0.502 (service installs, PowerShell 4103/800, WMI consumers, XML
namespace quotes). Synthetic validation x2 + suite: see the next entry.

## REAL-CODE-1 (PREREG-REAL-CODE-1): code pack on real open-source history

60-day windows ending 2026-12-03 (aggregates only; per-author detail
local): ruff 1,220 commits / 87 authors: 16 cases, 0.533 alert events per
scored day; pydantic 213 / 43: 4 cases, 0.133; fastapi 411 / 8: 2 cases,
0.067. Criterion 1 (<= 1.0 alert per day) PASS on all three.
Criterion 2 (no case driven by a benign class) FAIL: hand review of the
triggers: lockfile changed without its manifest 12 (routine lock refreshes
by cargo update / uv lock / Renovate), governance files (CODEOWNERS etc.) 7,
minified / zero-width / homoglyph lines 6 (ruff's own TEST FIXTURES for
Unicode confusables), one high-entropy value in fastapi (docs/test). Real
benign patterns the synthetic world did not model.
Fixes identified (not built; Moses asked to stop testing after this round):
(1) a lockfile-only refresh and bot authors (dependabot, renovate) are
context, not supply-chain evidence; (2) obfuscation checks skip test /
fixture paths like the secret checks already do; (3) governance-file edits
count only with another action signal. Networks: no public labelled
NetOps dataset known; the SRE pack's daily design does not fit public
minute-level benchmarks (NAB) without the minute fast path (not built).

## REAL-CODE-2 (PREREG-REAL-CODE-2): real-history fixes, code pack 0.5.0

F1 lockfile-only refreshes and F3 lone governance edits are context; F2
obfuscation / dangerous-call checks skip test, fixture and generated
paths. Synthetic P4D seeds: recall 1.0, precision 1.0 (unchanged). Dev
repos (REAL-CODE-1's): cases ruff 16 -> 7, pydantic 4 -> 2, fastapi 2 -> 1.
Judge, once, encode/httpx (60 days to 2026-11-26): only 6 commits in the
window (weak evidence, said plainly; not swapped after the fact); 1 case,
0.033 alert events per day: criterion 1 PASS. The case is the "Version 1.0"
release commit (large rewrite with deletions, new network code in an HTTP
client library, CI edits): not a documented benign class, so criterion 2
PASSES as written, but it is honestly a false alarm (a legitimate major
rewrite looks unusual). Remaining dev cases (ruff 7) are dominated by
unusual-area / unusual-hour context plus dangerous calls in non-test code.

## UNKNOWN-FORMATS-1 (PREREG-UNKNOWN-FORMATS-1): onboarding on never-seen formats

16 synthetic formats from public layouts (tools/unknown_formats.py), dev 8 /
judge 8. Evaluator aligned with the prereg BEFORE any code change: roles
scored are time, user, src_ip, dst_ip, action/operation (my first draft also
scored "outcome", which the prereg does not list); a time split into date +
clock columns counts as time.
- Dev before: PRIMARY 5/8 (IIS W3C, nginx JSON user, pipe-delimited
  day-first dates failed). infer-1.1.0 (W3C #Fields, slash dates with order
  from values / chronology / operator, null tokens, vocabulary): dev 8/8;
  all 611 existing onboarding tests unchanged.
- Judge, once, after the freeze: PRIMARY 6/8, ALL ROLES 6/8. Total 14/16:
  criterion (>= 13/16) PASS. Deterministic on all 16.
- Judge misses: Palo Alto headerless CSV (user written domain\user is not
  typed as a user); Windows DHCP CSV (header names with spaces, "IP
  Address", defeat header detection, so time and IP are unnamed).
  Fixes after the judge are allowed but cannot be scored on these formats
  again; they are marked post-judge.
- Post-judge (infer-1.1.1, NOT a fresh measurement: the judge formats were
  seen): DOMAIN\user typed as a user; spaced header names accepted. All 16
  formats then map right; 706 onboarding tests unchanged. A fresh test of
  1.1.1 needs formats nobody has looked at (Moses's machine).

## LLM layer for every engine (v1.0)

Found: the LLM was wired only into the endpoint engine's triage; cases
from the event-level, perimeter, reliability, code and network engines
never reached it (a test with a fake provider showed 0 calls on the sample
run's 2 cases). Fix: umbra_core/llm_review.py, one review layer applied in
with_incidents to every engine's cases (tool and platform runs): triage
verdict (code keeps the verdict; a missing / refused / out-of-schema /
lower model answer escalates to needs_human; never lowers, never touches
risk) plus an explanation (display only). Budget 50 cases per run, fixed
order, counted in the manifest. No LLM: byte-identical output to before.
integrations/claude_llm.py: optional Claude adapter (claude-opus-5-5,
structured output, server-side refusal fallback, prompt-injection
wrapping); OFF unless passed in; wrap in RecordReplayLLM for determinism.
Tested with fake clients only (no network, no key used in this project).
- FOUND after the judge (not pre-registered, stated plainly): the PRIMARY
  metric scored the field mapping only. Checking events end to end, 4 of
  16 formats produced ZERO events from a right mapping (Azure sign-ins with
  numeric result codes, Duo JSON, Cloudflare, DHCP), and Postgres free text
  lost its failed logins. infer-1.1.2 / 1.2.0: auth result wording in free
  text, quoted user names, source-level auth evidence (a field name or
  values in the auth vocabulary, constants included: never a firewall with
  a user column), vendor key prefixes (ClientRequestURI). Now 15/16 formats
  yield an event for every line; DHCP is context only (no user, no
  destination) and yields none by design. Numeric result codes give status
  "unknown", never a guessed success. Scan + apply: about 60,000 lines/s,
  linear to 100,000 lines. 764 onboarding tests green.

## SRE intake on unknown formats (reliability-intake-1.1.0)

Probe (synthetic, 4 never-seen formats) found: CloudWatch's 5xx counter not
recognised (error rate lost); Datadog span durations in NANOSECONDS read as
milliseconds (latency off by 1e6, silently); slash-dated CSV refused (no
time role). Fixes: vendor prefix stripping and 5xx counters; latency unit
from magnitude ONLY for keys without a unit in the name (median >= 1e6 ->
ns, < 30 with fractions -> s), always written to the mapping's unit_notes
so the reviewer sees it; slash timestamps with the shared day/month order
logic. All 4 map right and produce rows; platform tests green.

## P-SRCNOVEL (PREREG-P-SRCNOVEL.md, sha256 69c3b2c7...)

Found by an end-to-end test on a never-seen Duo-style format: a 40-account
spray from one never-seen external IP raised no case (one evidence family
on the source). NOVEL_SOURCE (support-only, first-seen external source vs
the org baseline). Criterion 1 PASS. Criteria 2 and 3: see below.

## Network intake on unknown formats (network-intake-1.1.0)

Probe (4 never-seen formats): vendor syslog (Juniper, MikroTik) already
worked; interface-counter CSV (ifHCInOctetsUtilPct, ifInErrorsRatio, ...)
and probe JSON (target_device, rtt_avg_ms) yielded nothing. Token fallback
(only when the exact vocabulary finds nothing; keys with a unit the gauges
do not take are never guessed): all 4 now yield their measures.


## REAL-NET-3 / P-FLOW, DEV result (PREREG-REAL-NET-3): not frozen, not merged

Onboarding O1 (bytes vocabulary) works: bytes back now derived on Argus
flows. P-FLOW peer features (fan-out, ports, no-response share, rhythm,
rarity; robust z + rank gate; busiest 10-minute window) on DEV scenarios
5, 7, 11: infected hosts with a case 0/5; findings on infected 2/5; cases on
unlabelled background hosts 14. Diagnosis (dev only): a few background
hosts in the same university network (P2P clients / scanners, e.g. 1,000+
unanswered destinations and thousands of rare ports) are far more extreme
than the lab bots (ranks 4 to 30 of about 100 on every feature, including
C2 rhythm). Unsupervised peer anomaly finds the most abnormal hosts, which
CTU-13 labels "background" (unknown), not the moderately unusual bots.
Not tuned further on 5 infected hosts (overfitting). The test scenarios
(6, 12, 4, 10, 13) are untouched. Next: a benchmark with a clean baseline
period then attacks, where per-entity history (Umbra's 30-day baselines)
applies: LANL (needs Moses's registration) or CSE-CIC-IDS2018 (AWS open
data).
Role-matched peers (dev experiment, no product change): restricting peers
to client-like hosts (inbound fan-in <= 5) moves the scenario-11 bots to
ranks 2-3 of 42 on no-response share, but the scenario-5 bot is itself
server-like (excluded) and the scenario-7 bot stays mid-pack (ranks 4-26).
Modest; not built on 5 infected hosts. The history-based benchmark (LANL)
is the next real test.
(Restored Dec 4 from branch realnet: the P-FLOW code itself stays unmerged, as decided.)
- P-SRCNOVEL criterion 2 (loaded machine, both runs concurrent with other
  jobs): every non-time category identical before / after (recall 82.6,
  false-benign 100, budget 100 at 13.53 cases/day, precision at budget 100,
  adversarial 100, auto-clear 100, coverage 75.2, log-source agnostic 72.7,
  determinism 100). Efficiency 68.8 -> 65.2 (CPU 7.27 -> 7.67 s per 10k
  events) while a full test suite ran alongside the "after" run: the overall
  is lower on this pair, so criterion 2 is judged on the unloaded gate
  validation (recorded below when it lands), not declared passed here.

## Independent review of the v1.0 diff (subagent, Dec 4): 9 findings, all fixed

A reviewer that had not seen my reasoning read the diff and confirmed most
findings by running them:
1. sanitize._num crashed on NaN / inf (JSON accepts NaN): fixed, counted.
2. auth-source evidence matched SUBSTRINGS (processor -> "sso",
   catalog_index -> "login") and host values (login.microsoftonline.com):
   a proxy log became an auth trail. Now whole name tokens; value evidence
   never from host / URL / email / IP fields.
3. "not authenticated", "could not be authorized" read as success: now
   failures.
4. "the user's session" gave user "s": the quote must close.
5. Platform runs reviewed cases with the LLM twice (budget 100, not 50):
   budget is now per run, counting cases already reviewed.
6. SRE intake applied an undecidable slash-date order silently: now
   needs_review, with a date_order override.
7. Latency unit guessed from magnitude was wrong for small ms values:
   fractional values under 30 are no longer guessed (field unused, note
   says why); network latency_s no longer taken as ms.
8. CLI normalise still tracebacked on bad mapping files; apply_mapping now
   refuses malformed mappings itself.
9. Platform sanitizers dropped items silently and crashed on huge ints;
   _safe_raw hid detector errors: all now counted in manifest notes.
Minor: float class_uid, CLI maintenance drops, a later W3C #Fields
directive: fixed. Regression tests added for each. 876 related tests green.
- P-SRCNOVEL criterion 2, unloaded (gate validation, two runs, identical
  results hash e4317a02..., real OpenSSH check included): overall 72.7, the
  same as before the change (merged baseline 72.7); every quality category
  unchanged; efficiency 83.6 (5.98 s vs 5.85 s per 10k events, noise).
  PASS. Criterion 3 (full suite): gate evidence suite.json.

## REAL-LANL-1 result

LANL 2015 enterprise authentication (quiet attacks with history),
PREREG-REAL-LANL-1 + AMENDMENT (red-team-free month trains, red-team month
scored, weekday-aligned) + PREREG-P-AUTHGRAPH; run ONCE on Dec 4 (code tree
e7f6232..., the gate's code tree). 97,905,504 authentication events of 2,098
users (98 red-team + 2,000 sampled) over 63 days, 93,477 user-day records,
1,823 s single process. Capability gate: 9 channels present, min_channels 3
(unchanged).

| | dev users (hex 0-7) | test users (hex 8-f) |
|---|---|---|
| red-team users scored | 43 | 55 |
| with a case on a red-team day or the next | 1 (0.023) | 1 (0.018) |
| on the watchlist only | 1 | 2 |
| cases on non-red-team users | 20 (0.67/day) | 24 (0.80/day) |

All cases 53, alerts after the alert layer 13 (about 0.4 per day).
Detector firings per user: rare_dest_host 13.8 per red-team user vs 6.4
per other user (about 2x enrichment), multi_entity_day 4.7 vs 0.6 (about
8x): the evidence is there, but rarely in two independent families on one
user-day, so the corroboration gate holds it back. Verdict: user recall is
very low; the false-alert load is very low. This is the measured baseline
for the next round (any change informed by dev users only, per the
prereg).

Deviations, stated plainly (not written down before the run):
- The prereg names api.detect_events (endpoint + event-level engines). The
  tool streamed into api.detect_records (ENDPOINT engine only): the
  event-level engine holds all events in memory and 98M events do not fit.
  So AUTH_SPRAY / NOVEL_SOURCE and other event-level detectors did not run
  on LANL.
- Measure 2 (red-team user-day pairs with a case) was not computed by the
  tool; measures 1, 3 and 4 were.
- P-AUTHGRAPH criterion 1 (synthetic hash identical to the merged run) was
  not checked in isolation: the gate validation hash (e4317a02...) differs
  from the merged run (f82d5a64...) because later changes are in the same
  tree; every scorecard category value is identical to the merged run.
Per-user details stay local (runs/, not in git).

## REAL-LANL-2 result: P-PIVOT + P-FLEETGRAPH (PREREG-REAL-LANL-2.md, sha256 a1515aac...)

Frozen before test users were scored (commit cea510a), measured once with
tools/real_lanl.py on the same selection and windows as REAL-LANL-1.
(The result file's "prereg" string still names LANL-1: the tool's label was
not updated before the run; the run is the LANL-2 measurement.)

What changed (log-source agnostic: needs only user, source host and
destination host on authentication events):
- assemble: fleet-history auth-graph features (start-of-day state, batch ==
  streaming): pivot_src_new_accounts / pivot_src_accounts (a source host
  that newly serves many accounts the same day), fleet_new_edges,
  fleet_rare_dests;
- five GRAPH detectors, fleet-calibrated (no new threshold): pivot_src_fanout
  (channel pivot), graph_new_src_hosts, graph_new_dest_hosts,
  graph_fleet_new_edges, graph_rare_dests;
- gate: a pivot finding anchors the existing 2-channel rule; pivot cases are
  exempt from the per-entity case budget (the alert cap still applies);
- fixes: rarity of an EMPTY value is 0 (34 of 85 dev false cases);
  own-history novelty needs a baseline history (15 dev false cases).

| | dev users | TEST users | criterion | |
|---|---|---|---|---|
| red-team users shown to a human (alert) | 17 / 43 (0.395) | 23 / 55 (0.418) | C1 >= 0.25 | PASS |
| red-team users with a case | 16 / 43 (0.372) | 22 / 55 (0.400) | C2 >= 0.20 | PASS |
| red-team user-days with a case | 26 / 81 (0.321) | 34 / 95 (0.358) | reported | |
| case days on non-red-team users | 1.47 / day | 0.87 / day | C3 <= 2.0 | PASS |
| alerts, whole selection (2,098 users) | 1.87 / day | | C3 <= 4.0 | PASS |
| synthetic results hash | e4317a02... (identical) | | C4 identical | PASS |

REAL-LANL-1 on the same users: 1 / 43 dev, 1 / 55 test. The pivot detector
fired on 26% of dev red-team days and on 3 of 23,483 other dev user-days.
Stated limit (in the prereg): dev and test users share one red-team
campaign (same attack machines), so the test number is "same campaign,
unseen accounts", not "unseen campaign".

Parked, not shipped: Sigma rules on Windows events (local branch
wip-sigma-windows). Moses: Umbra will never process Windows event logs, so
Windows benchmarks (OTRF, Splunk) are no longer targets.

## Moses's log sources (Dec 4) and what changed for them

Moses: Umbra will NEVER process Windows event logs. His sources: identity /
SSO, Linux / SSH / auditd, cloud audit (incl. Alibaba Cloud ActionTrail,
management AND data events), network flow / firewall / DNS, and Kubernetes
audit logs. Windows work (Sigma on Windows events) is parked on a local
branch and not shipped; OTRF / Splunk are no longer targets.

### P-CLOUDAUDIT (commit 15e1242)
- ActionTrail was NOT recognised before (infer mapped only the time field).
  Now a known format: ConsoleSignin -> authentication (failure on
  errorCode), every other event -> API operation "Service:EventName" with
  event_category (management / data), read / write, identity type, caller
  IP (service hostnames and "Internal" are not addresses) and user agent.
  The data-event structure is assumed to match management events with
  eventCategory "Data" (the official data-events page returned no content
  when fetched).
- CloudTrail now keeps sourceIPAddress and userAgent (it dropped them, so
  new-source and spray logic could not run on CloudTrail).
- Cloud control-plane rows in API_SENSITIVE (vendor-neutral AWS / Alibaba
  names): access keys and login profiles (T1098.001), policy attach
  (T1098.003), trail stop / delete (T1685.002), MFA removal (T1556.006);
  API_BULK_OBJECT_READ (S3 / OSS GetObject, floor 500 objects or 5x the
  identity's own p95; design value, no tuning data exists).
- tests/test_actiontrail_end_to_end.py: the planted attack gives 4 alerts,
  the compromised RAM user "malicious" with T1098.001 / T1098.003 / T1530 /
  T1685.002, the spray source T1110.003; 60 quiet days give 0 cases.
- Synthetic: every scorecard category identical; the hash moves only
  because onboarding lists the new detectors.
- No public labelled cloud-audit dataset with benign background exists
  (checked: invictus-ir aws_dataset, one hour, no background; flaws.cloud,
  unlabelled), so cloud detection is measured on synthetic worlds only.

### REAL-K8S-1 (PREREG-REAL-K8S-1.md, sha256 df5c452f...): ALL PASS
Real kube-apiserver (k3s 1.33 in a container, audit level Metadata), four
service-account identities plus the control plane, 42 rounds compressed to
one day each, attacks with the stolen CI identity in rounds 33 and 38.
11,327 audit events, 0 unparsed, 22 identities. K1 attacker alerted on both
attack days; K2 2 of 5 techniques per day (T1552.007 secrets listing,
T1098.006 cluster-admin binding); K3 0 alerts on any other identity (the 3
counted days were the attacker's own incident spanning its two attacks);
K4 0 unparsed. Missed: T1611 (privileged hostPath pod, invisible at
Metadata level, expected), T1609 exec (the rule matched only CREATE but
kube-apiserver 1.30+ logs websocket exec as GET: a real bug), T1528 token
minting (no rule). Both fixed after the run and judged on new data
(PREREG-REAL-K8S-2, fresh cluster, new seed, attacks in rounds 31 and 40).

### LANL with process events (proc.txt.gz): negative result, not shipped as a claim
Process starts of the same 2,098 users (7.27M events) merged with auth
(tools/real_lanl.py --proc). Dev users only: without correction 22 / 43
red-team users alerted but false case-days 4.70 / day (auth only: 17 / 43
at 1.47). All the gain came through rare_process, which picks the rarest of
k distinct processes of the day (a minimum over k draws). With the Sidak
correction p' = 1 - (1 - p)^k (shipped: statistically right, k <= 1 leaves
every existing record unchanged) the gain disappears: 17 / 43 at 2.90 / day.
Process events did not improve LANL detection; test users were NOT spent on
it. Lead for later: process names almost no other account runs (6.8x lift
on dev) as a fleet feature.

### REAL-K8S-2 (PREREG-REAL-K8S-2.md, frozen before the logs existed): ALL PASS
Fresh k3s cluster, seed 77, attacks in rounds 31 and 40, measured once from
commit 112f12f (clean export). 10,457 audit events, 25 identities, 0
unparsed. K1 attacker alerted on both attack days; K2 4 of 5 techniques on
each day (T1552.007 secrets listing, T1609 exec, T1528 token minting,
T1098.006 cluster-admin binding); K3 0 false cases and 0 false alert days
on the 24 other identities; K4 0 unparsed. Missed: T1611 privileged hostPath
pod, invisible at the Metadata audit level (as predicted). Operational
advice for Moses: log pods (create) at Request level in the audit policy so
the pod spec (privileged, hostPath, hostNetwork) is visible.
Limits: one lab cluster, compressed time (one round = one day), attacks
written by the same author as the rules.

### REAL-LINUX-1 (PREREG-REAL-LINUX-1.md, frozen before test): L2 FAILED
Splunk attack_data Linux auditd, 60 datasets (23 dev / 37 test), measured
once on test from commit bb62ea8.
| | dev (23) | TEST (37) | criterion | |
|---|---|---|---|---|
| datasets that parse | 23 (was 6) | 37 | L1 all | PASS |
| technique recall | 0.652 (was 0.0) | 0.270 | L2 >= 0.40 | FAIL |
| technique in a case | 0.261 | 0.081 | reported | |
| off-label findings, median | 0 | 0 | L3 <= 1 | PASS |
Why test is lower: the test half is dominated by techniques the rules do
not cover by design or that dev never showed: discovery (whoami, find,
lsmod, network tools), at jobs (T1053.002), base64 decoding (T1140),
hidden files (T1564.001), split exfiltration (T1030), password-store
search (T1555.005), doas (T1548.003). Three misses are a label difference:
osquery / sysmon / service stops were detected but tagged T1685 (impair
defenses) while the dataset labels T1489 (service stop); counted as misses.
Nothing was tuned on the test split. Parsing is the lasting gain: real
auditd (interpreted format, PROCTITLE-only, SERVICE_STOP, PATH) now
normalises; before, most real auditd recordings produced no events.

REAL-LINUX-1 L4: synthetic validation every category identical (hash d5564270..., moved only by onboarding listings of the new Linux detectors); full suite 1,803 passed, 0 failed (mcp test skipped in this venv). PASS.

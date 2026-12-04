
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

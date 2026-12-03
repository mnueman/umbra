# Claude, Day 4 3 PM run, continuation (v10): what changed and why

Started from v9 as sent at 3:59 PM (rebuilt from the code page, 57/57
sha256 match, 65.1/100 and results hash 4649b0c7... reproduced).
Every number below is from runs in this continuation. Pre-registration
for R1 to R5 is in PREREG-v10.md, written before each measurement.

## 1. Log-source agnostic onboarding (Moses's top priority, Dec 2 4:06 PM)

- umbra_val/source_map.py (contract): every DayRecord field a detector
  reads mapped to its OCSF class and attribute; 10 named source
  profiles; capability() per detector and per agent; capability_from()
  for a MEASURED profile. Fix found while building the raw path:
  lsass_access was counted runnable from any Process Activity source;
  it now needs a process-access source (Sysmon EID 10 or EDR).
- umbra_val/ocsf.py (working path): raw lines -> format detection ->
  OCSF events -> measured profile -> capability -> agent modules ON/OFF
  -> rule pass with the scored rule tables (imported, not copied) ->
  per (user, day) aggregation into DayRecord fields. Fifteen real public
  formats: Kubernetes audit, AWS CloudTrail, Linux auditd raw (records
  joined by serial, EXECVE hex args decoded), Cisco IOS syslog, NCSA
  Combined web access, Zeek conn JSON, Zeek dns JSON, Windows event XML
  (Security 4624/4625/4663/4688/4698/1102, Sysmon 1/3/10/11), Okta
  System Log, Linux auth.log (sshd, sudo), GCP Cloud Audit Logs, Elastic
  Common Schema JSON, CEF, LEEF, and flat Windows JSON (NXLog / OTRF
  layout). API-level Impair rules for CloudTrail
  (StopLogging/DeleteTrail, 0.0.0.0/0 ingress) and GCP (DeleteSink),
  success only.
- Onboarding answers three questions per source: endpoint detectors
  runnable (of 43), perimeter detectors runnable (of 39, PERIM_NEEDS),
  and (tactic, sub-technique) pairs supported (of 152, read from the
  scored rule tables by sub_pairs_by_detector, not copied).
- web_to_perimeter(): web access lines -> per-/24 perimeter features
  and the raw P_WAF_* scores the Reconnaissance detectors read.
- receipt_metrics(): LOGGING-channel inputs from raw sequence numbers
  (auditd serial, IOS seq): vol_log_events, seq_gap_max, and against a
  forwarded copy fwd_log_events and recon_missing_interior.
- Unparsed lines are counted and reported, never guessed. A class no
  detector consumes (web HTTP Activity 4002, IOS config change 5019) is
  reported as "collected, no detector".
- Sample lines in umbra_val/samples are synthetic, written in the exact
  real formats. Not yet: vendor-specific extension keys beyond the
  common ones, and real customer data.

## 1b. Raw round trip, end to end, and what a source set buys

- umbra_val/roundtrip.py: DayRecords rendered as raw ECS JSON, re-ingested
  by ocsf.normalise + aggregate, compared on 15 fields (off-hours logons
  from timestamps with a work-hours context). Scored world
  851/851 entity-days, depth 40/40, Impair 64/64; rule hits from raw lines
  equal the scored rules (40/40, 39/39). tests/test_v10_roundtrip.py.
- tools/diag/raw_e2e.py: all 11,550 scored-world records through raw
  lines (6,276,717, 0 unparsed) and back; scored pipeline results
  identical (258 cases, precision 0.601, recall_entity 0.855).
- tools/diag/source_scope.py: detection with only the detectors a source
  set can run. Full stack 0.855; Windows + Sysmon + forwarder 0.739;
  Windows without command line 0.206; CloudTrail + IdP 0.042; Zeek +
  proxy 0.018 (recall_entity, scored world).
- aggregate() fix: a Sysmon 10 process-access event was counted as an
  execution; it now sets lsass_access only. ECS parser reads file, 4698
  task, Sysmon 10, LogonType and cloud-module records.
- umbra_val/stream.py: streaming ingest (chunked lines, auditd held per
  serial, incremental ocsf.Aggregator, release_before watermark). Equals
  the batch path for any chunking; 158,259 lines/s on 504,148 lines.
  auditd "node=<host>" prefix now parsed; one open record per host.
- Not from raw yet: receipt metrics and category order (seq detectors).

## 1c. First REAL public logs (not synthetic), what they broke, what changed

- loghub OpenSSH_2k and Linux_2k (S31, 2,000 real lines each). Before:
  522 and 0 lines parsed. pam_unix failures (both layouts) were not read.
  The real data showed sshd "Failed password" and pam_unix
  "authentication failure" are the SAME attempt (same host and pid):
  counting both doubles failures. ocsf.dedupe_pam() plus the same rule in
  the stream Aggregator. After: 1,016 and 489 lines parsed (the rest are
  disconnects, reverse DNS warnings, ftpd, su; reported, no detector).
- Spray on real data: one source failed against 28 accounts (80
  failures) in a day. User-keyed entities split that into 28 small
  entity-days. ocsf.auth_to_perimeter() keys auth by source /24 (features
  only, not scored). R10 pre-registered for the next run.
- OTRF empire_mimikatz_logonpasswords (S32, 6,026 real Windows events):
  new parse_win_json (shared event mapping with the XML parser). lsass
  handles in the capture: powershell.exe 0x1010 (the dump) and svchost.exe
  0x1000, 0x1000, 0x2000 (routine). lsass_access now needs PROCESS_VM_READ
  0x10 (S33); a source that logs no mask keeps the old rule. Sysmon 10 has
  no user: Sysmon 1 ProcessGuid -> user is joined to SourceProcessGUID,
  else the event is keyed "host:<name>". No rule fires: in-memory Empire
  Mimikatz leaves no dump-tool command line and no mimikatz strings in the
  PowerShell 800/4103 logs.
- Eight more OTRF captures (9 in all, 44,659 events,
  tools/diag/real_otrf_batch.py). comsvcs MiniDump: rule_lsass_tool
  anchors (a real true positive). Dumpert and Task Manager dumps: lsass
  read joined to the user, no rule. DCSync, PsExec, WMI, SAM: no lsass
  read; 1,520 handles without VM_READ ignored across the 9 captures.
  PowerShell 4103 / 4104 parsed as "script" (rules read them, not counted
  as executions); Security 5156 outbound -> network on the host;
  -EncodedCommand decoded for the rules (the Empire stager turns off
  script block logging via cachedGroupPolicySettings: no rule yet).
  Batch aggregate seeds the ProcessGuid join from the whole file
  (newest-first exports). 4688 TimeCreated read when no UTC field; in
  the Dumpert capture it runs 16 h behind Sysmon UtcTime (not fixed).
  rule_pass now uses the same lsass read mask and GUID join as the
  aggregate. Entity key order: user, host, source IP.
- Security 4662 DCSync (Elastic logic, S34) -> rule_cred_dcsync T1003.006:
  fires on the DCSync capture only. Probes (probe_*, never scored): the
  PowerShell logging bypass (all 6 Empire captures, 0 of 3 others) and
  Dumpert by name next to an lsass read. estimate_field_offsets() (4688
  vs Sysmon 1 pairs) reports the 16 h TimeCreated skew; not applied.
- umbra_val/catseq.py: category sequence from raw lines (time from all 15
  formats, symbols from the scored rule tables). Not wired into scoring.
- LEEF delimiter: 0x form and 1 to 4 hex digits (S27); LEEF 1.0 is tab.
- Unparsed JSON lines report their channel / type and event id.

## 1d. R8 and R9 (pre-registered, both not shipped)

R8 (seq stops corroborating): range recall 0.867 -> 0.836, over the 0.02
limit. R9 (seq category ancestry, cfg.seq_category_ancestry, default
OFF): no effect on 5 worlds. Findings carry a new burst_channels field,
empty unless the flag is on. Details in PREREG-v10.md.

## 2. rule_lsass_tool (R1, Muse item 6)

lsass narrowed to the dump-TOOL command line (comsvcs MiniDump incl.
#24/#65560 ordinals, mimikatz sekurlsa, nanodump, pypykatz live,
lsassy, handlekatz) AND lsass_access. procdump -ma lsass is excluded on
purpose (the documented admin twin) and reported as the known evasion.
Generator twin fix: the admin procdump day now writes its real command
line and process (no rng draws). Twin test non-vacuous on 5 worlds,
benign fires 0. Shipped as a RULE anchor on the pre-registered range
criteria.

## 3. Impair Defenses depth (R2), TA0112 under ATT&CK v19

umbra_val/impair.py: 12 subs, 39 variants, 25 planted benign twins,
claim rule fired >= 1 AND C3 >= 1 AND twin pass AND twins >= 1.
Evasion hardening after the first measurement: auditd kill/pkill,
boto3 cloudtrail stop_logging, rm with split or long --force flags.
Residual evasion: certutil -addstore root from a UNC share.

## 4. Ramp-suspect closure (R5, Muse item 8), shipped default ON

Rule: a ramp-suspect entity whose quarantined share of its retrain
window is >= 0.5 gets the whole window quarantined. Label-blind.
Criteria met at both scopes; see PREREG-v10.md and section 6.

## 4b. Perimeter rule_anchor switch

perimeter.build_cases accepts gate["rule_anchor"] and
gate["anchor_exclude"]; PERIM_GATE sets neither, so shipped results
are unchanged. Used for R6 (failed) and the R7 exploratory arm.

## 5. Pins rewritten with reasons (none deleted)

Range, near-miss and adjacency grid hashes re-frozen (frozen values
still win every grid); CORROBORATE 7429 -> 7435; required quarantine
734 -> 741; control (a) 7/11 -> 8/11; controls (b)/(c) run on the
closure-OFF configuration (closure leaves only 1 real ramp-tail day;
the controls need 2 and 3 to exercise the slice budget).

## 6. Measured results (runs B and C, identical hash 4351015629a4474c...)

- Overall 65.1/100, capped by Detection recall (perimeter 0.651).
- Coverage 67.6: pairs 218/618 (v9 206); Impair Defenses 13/38 (v9 1).
- Determinism 100; efficiency 93.7 (5.335 s/10k); false-benign 0/295.
- Tests: see RESULTS.md (final suite on the frozen tree).
- Labelled retrain gate v4 9/11, lost known-bad 2 (v9 9). Label-blind
  9/11 at broad (lost 6) and off (lost 2); at off the whole failure is
  u092:56, a calibration-edge loss.
- R6 perimeter RULE anchor: FAIL on range, not shipped. R7 (scan rules
  never anchor) registered for the next run; exploratory numbers in
  PREREG-v10.md.
- Muse's v8 rebuilt from the Day 4 code PDF and rerun: 64.2, hash
  86f08978..., identical to the reported hash.

## 1e. Late v10 (18:00-18:20 PT)

- canonical_cmd: argv0 becomes a bare name before the rule pass. Real effect: the OTRF SAM
  dump (`"C:\windows\system32\reg.exe" save HKLM\sam sam`) now fires rule_cred T1003.002.
- `_ev`: user "-" becomes "" (Windows uses "-" for no user), so entity keys fall back to host.
- Sysmon 13 autostart writes (Run, RunOnce, Winlogon Userinit/Shell) become class 1006,
  persist_kind registry_autostart. On 20 OTRF captures: 4 events, 1 attack, 3 benign
  (Teams, MsMpEng x2). Needs a baseline before scoring use; not scored.
- 20 captures in total, 239,896 events, 169,835 unparsed (top: Sysmon 12, 7, 13; PowerShell 800).
- Real FP in a scored rule: T1003.002 on reg export of a SYSTEM subkey. R11 pre-registered.
- lsass handles with PROCESS_VM_READ on 20 captures: 25. Dump tools 8, benign 8 (CollectGuestLogs 4,
  csrss 2, wininit 2), ambiguous 9 (wsmprovhost, only in the PS-remoting attack capture).
  The mask filter alone is not enough; a reader baseline is needed.

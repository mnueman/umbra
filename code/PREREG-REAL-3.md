# Pre-registration REAL-3 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before any change below and before any Splunk
attack_data file is downloaded.

REAL-2 test verdict (OTRF test): technique recall 0.326, off-label median
1. The OTRF test recordings have now informed two verdicts, so they are no
longer a clean held-out set.

## Changes (from the dev diagnosis; OTRF dev only informs them)

P1 parse service installs (System 7045, Security 4697: ServiceName,
   ImagePath) as service-creation events; RULE T1543.003 when the image
   path runs a shell or script host, an encoded command, or lives in a
   user-writable path; Defender driver paths excluded.
P2 parse PowerShell 4103 Payload and 800 pipeline text as script views
   (deduplicated per host and day), so the existing rule tables see module
   activity (sekurlsa::, lsadump::, Get-NetSession ...).
P3 keep the parent process (Sysmon 1 ParentImage, 4688 ParentProcessName);
   RULE T1047 when wmiprvse.exe spawns a shell, script host or LOLBin.
P4 parse WMI subscriptions (WMI-Activity 5861, Sysmon 19/20/21); RULE
   T1546.003 for CommandLine / ActiveScript event consumers.

## Judge: a NEW public dataset, never used before

Splunk attack_data (https://github.com/splunk/attack_data, Apache-2.0):
Windows Sysmon / Security datasets labelled by ATT&CK technique in their
YAML metadata. Selection rule, fixed now: every dataset whose YAML lists a
Windows Sysmon or Security source file of at most 50 MB, up to 120
datasets in path order. Measured once, after the changes, with the same
evaluator (technique recall, off-label median); OTRF dev and test
reported beside it.

Criteria: 1. Splunk technique recall >= 0.30 (a first measurement on a new
dataset; the bar is the REAL-2 OTRF test level minus a margin, stated
before seeing any data); 2. OTRF test recall not below 0.326 and off-label
median not above 1; 3. synthetic validation not worse (scored world
precision_day, recall_entity, false-benign; depth worlds 0 benign fires);
4. full suite passes.
Falsifier: any fails; reported with numbers.

# Pre-registration REAL-2 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after the REAL-1 baseline and a DEV-ONLY diagnosis
(tools_local/real1_dev_diagnosis.md, outside git: it quotes attack
evidence lines), before any of the changes below.

REAL-1 baseline (OTRF, technique recall): dev 0.155, test 0.174.

## Phase 1: structural (from the diagnosis)

S1. Every command, not one per day. assemble keeps ONE process and ONE
    command line per (entity, day) (`_pick`); on real hosts the attack
    line loses to routine lines, so command-line rules never see it.
    DayRecord gains cmd_views: the distinct (process, command line, kind)
    of the day (kind "process" or "script"; capped at 2,000 per
    entity-day, the overflow counted); every RULE detector that reads the
    process or command line is evaluated on each view and fires with the
    sub-techniques of the views that fired. Records built directly (the
    synthetic generator) have no views and are scored exactly as before.
S2. rule_masquerade: compare the FILE NAME of the command line's first
    token with the process name, case-insensitively; skip script-text
    views and PID-only lines (the bug: a full path never equals a name).
S3. rule_cmdline_obfuscation: process command lines only, not script-
    block text (ordinary PowerShell syntax such as ${ fired).
S4. NOVEL_COUNTERPARTY: silent for an entity with no baseline days;
    multicast and the Azure wire server 168.63.129.16 are never novel.
S5. Evaluator: revoked ATT&CK label IDs map to their successors (the
    product's own revoked-ID table), e.g. T1562.002 -> T1685.001.

## Phase 2: content (from the diagnosis's ranked fixes, dev-informed)

F2 LOLBin per view, case-insensitive, gated on arguments (URL,
javascript:, .sct/.hta/.chm/.cpl, regsvr32 /u /i:, user-writable paths);
F9 impair-defence additions (wevtutil sl / set-log, Stop-Service EventLog,
ProcessCreationIncludeCmdLine_Enabled 0, MiniNt key); F5 parent process
kept, T1047 rule (wmiprvse.exe children, wmic /node: or process call
create); F12 baseline-free autostart rules (Run / Winlogon /
UserInitMprLogonScript values launching script hosts; schtasks /create
/tr <script host>); F6 service installs (7045 / 4697) with suspicious
image paths; F4 PowerShell 4103 Payload and 800 text as script views.
Each may be dropped if it raises off-label findings on dev.

## Criteria (judged ONCE on the TEST recordings after phases 1 and 2)

1. Test technique recall >= 0.35 (baseline 0.174).
2. Test off-label findings per recording (median) not above the baseline
   (5), with rule_masquerade and rule_cmdline_obfuscation off-label counts
   reported.
3. Synthetic validation: scored world precision_day, recall_entity and
   false-benign not worse than 62333b3f's (0.538, 0.855, 0); depth worlds
   0 benign fires; determinism over two runs.
4. Full suite passes.
Falsifier: any fails; reported with numbers. A change that fails 3 is
reverted.

# Pre-registration REAL-LINUX-1 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after dev-split measurements and BEFORE any test
dataset is evaluated. Test datasets (37) were downloaded but never parsed.

## Data
Splunk attack_data (Apache-2.0), Linux auditd recordings: every dataset
YAML with an auditd source file of at most 50 MB (60 datasets), split by
sha256(yaml path) first hex 0-7 dev (23) / 8-f test (37). Short single-
technique captures, no history: this measures rule coverage and parsing,
not anomaly detection. Evaluator: tools/real_linux.py.

## Baseline (dev, before changes)
17 of 23 dev datasets produced ZERO events; technique recall 0.0.

## Changes (from dev error analysis; generic, not dataset strings)
1. auditd parsing: interpreted format (MM/DD/YYYY timestamps, " : "
   separator, auid names); PROCTITLE (hex or interpreted) and SYSCALL execve
   as process events when there is no EXECVE; exe kept as process_path;
   hex decoding only on fields auditd encodes (argc=73 was decoded as "s"
   and crashed); every audit record also becomes a rule view (class 99).
2. LINUX_CMD_RULE: 18 rules from ATT&CK Linux techniques, first use per
   identity; strong ones (reverse shell, download-and-execute, history
   clearing, destruction, audit / firewall tampering, shadow access,
   sudoers NOPASSWD, authorized_keys write) are RULE family, routine admin
   ones (useradd, usermod to admin groups, crontab edit, kernel modules,
   shell profile edits, clipboard, key search, setuid, systemd units) need
   a second family.
3. LINUX_SECURITY_STOP (SERVICE_STOP of auditd / firewall / MAC / EDR / AV
   units) and LINUX_SENSITIVE_PATH (PATH records on sudoers, shell
   profiles, authorized_keys, shadow, cron, systemd units, ld.so.preload,
   pam.d; first use per identity).
4. SigmaHQ Linux rules (process_creation + auditd, 97 rules, DRL 1.1) via
   the deterministic evaluator; a bare program name is matched as "/name".
Not attempted by design: discovery commands (T1016, T1082, T1083),
crontab with no arguments in the log.

Dev after changes: technique recall 0.652 (15 / 23), in cases 0.261,
off-label findings median 0.

## Criteria on the 37 TEST datasets (measured once)
L1. parse: every test dataset yields events (skipped 0).
L2. technique recall >= 0.40.
L3. off-label findings per dataset, median <= 1.
L4. synthetic validation: every scorecard category identical to the
    current release values; full suite passes.
Stated limit: the rules were written by someone who has seen the dev
datasets; the test split shares technique families with dev.

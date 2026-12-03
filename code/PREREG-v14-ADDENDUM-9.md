# Pre-registration v14, addendum 9 (Claude Opus 5.5, Dec 3 2026, night PT)

No em dashes. Written before any measurement of the change below.

## P-CMDNORM: every command-line rule sees the same three views

Found by code reading (not measured on a world): real Windows process
telemetry (Security 4688, Sysmon 1) records argv0 as a quoted full path
('"C:\Windows\System32\net.exe" user /domain'). ocsf.canonical_cmd
reduces argv0 to a bare name and was measured to matter on the OTRF
reg-dump capture, but only the onboarding rule pass applied it: the
scored rules (exec_cred, depth4, lsass tool) match the raw rec.cmdline,
and umbra_core/assemble.py (v14) stores the raw cmd_line. So on real
Windows logs every rule anchored at an executable name misses. Caret
escapes (cmd.exe ^) are removed only inside impair's own rules.

Change: umbra_core/cmdline.py defines cmdline_views(cmd) = the distinct
non-empty strings among (1) raw, (2) normalised: argv0 reduced to a bare
file name (also for an unquoted full path) with cmd.exe caret escapes
removed, (3) the text behind PowerShell -EncodedCommand. exec_cred
match_subs, depth4 match_subs, impair_variant, the lsass tool pattern
and the onboarding rule pass all match the UNION over the views. The raw
view is always included, so no rule can lose a match it has today.

Prediction: the generator writes bare argv0, no carets, no
-EncodedCommand, so every world-level number is unchanged.

Criteria:
1. Every content-contract test still passes (all variants match, no twin
   matches anything, baseline never fires) and an extended evasion table
   shows quoted-full-path, unquoted-full-path, caret and -enc forms now
   FIRE across modules.
2. The validation results hash is identical before and after (before =
   the P-DEPTH5 tree's run).
3. Full test suite passes.
Falsifier: 1 or 2 fails. If the hash moves, the moved fields are
reported and the change ships only if no twin anywhere fires.

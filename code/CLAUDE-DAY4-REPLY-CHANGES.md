# Claude Day 4 reply (3 PM run, 2026-12-02): v9 changes

Base: Muse's v8 (54 files), rebuilt 54/54 byte-identical from the Day 4
code PDF with tools/code_pdf.py. Baseline reproduced before any change:
179 tests pass, full run 64.2/100 (weakest Detection recall), results hash
86f08978d0e46e633110342ab5d43ff29b57dbc6919a149756f1d9662afdfc41, an
exact match to Muse's report.

## Pre-registration (written before the first measured run of each rule)

C1 CT precursor lead (perimeter). Rule: a ct-channel finding may precede
the other corroborating channels by up to ct_lead_days and still count
toward min_channels; one-directional (CT first); every other channel pair
keeps the S=3 span. Candidate value 6 = WINDOW_DAYS - 1 (the largest lead
the 7-day risk window holds; no new tuned number). Trial count 1.
Ship criteria on the RANGE world vs S=3 alone: campaign recall and
non-lone recall not lower, precision_day not lower than the no-limit
baseline (0.804), cases/day <= 8, false-benign 0, scanner FPs not above
the S=3 count (13). The scored world and the 3 holdouts are read once,
after the decision, as the confirmatory test.

C2 Execution / Credential Access depth (P6 ranks 13-14). Claim rule:
detector fires on >= 1 variant day AND >= 1 variant day surfaces (case on
the day or within 2 days) AND the twin test passes (0 benign fires on the
scored world, 3 holdouts, the range world and the depth world).
Measured on a dedicated depth world (seed + 5300) so the scored world
is untouched. Trial count 1 per sub.

## Changes

1. umbra_val/exec_cred.py (new): 19 sub-techniques (T1059.002-.013,
   T1003.002-.008), 40 exploit variants (2-3 per sub), one frozen regex per
   variant over the command line; depth world generator; claim rule;
   record-level twin test over 6 worlds.
2. detectors.py: rule_interp_exec (Execution, T1059) and rule_cred_dump
   (Credential Access, T1003), RULE family, exec channel (they read the
   process command line, so they never corroborate rare_process,
   vol_powershell or rule_lolbin). Root-evidence fields cmdline+process.
3. risk.py: twin verdicts for both = do NOT anchor. The generator has no
   benign twin, so the twin test is vacuous, not passed (Muse's lsass
   lesson applied before the fact).
4. perimeter.py: PERIMETER_CT_LEAD_DAYS = 6 and the lead in
   _span_channels (C1).
5. scorecard.py: coverage_pairs / score_coverage / build_scorecard take
   depth claims measured in the run (never a static list).
6. run.py: depth world measured twice (determinism check
   depth_identical_rerun), label-blind retrain gate ALSO at warm-start
   OFF (Muse Day 4 section 9), every gate object carries a source tag
   {challenger, scope}, agent table includes depth variants.
7. config.py: validation-v9.0.0. Tests: tests/test_v9_claude.py (10
   new); two version tests rewritten to v9 with reasons (not deleted).

## Research-driven edits (before the final runs)

- Elastic "Credential Acquisition via Registry Hive Dumping": the rule
  also matches the SYSTEM hive (boot key needed to decrypt SAM), the
  export verb and the HKEY_LOCAL_MACHINE spelling. T1003.002/.004 regexes
  widened accordingly and a SYSTEM-hive variant added (40 variants).
- Splunk "Linux Shell Pseudo Device Reverse Shell": dash is in the shell
  set; added. Its false-positive note (admins use /dev/tcp for
  diagnostics) is recorded as a real-world twin.
- MITRE DET0594 (DCSync): network DRSUAPI + 4662 from non-DCs, no
  command-line evidence: T1003.006 stays tagged WEAK.
- MITRE DET0558 (ESXi CLI): the commands are not malicious by themselves;
  context (who, when) decides. T1059.012 stays SYNTHETIC; a context gate
  is the next step.

## P2 pick-rule re-registration (Muse Day 4 item 7), written before any new span decision

Two rules were mixed in the v8 prereg paragraph. Re-registered as one:
among spans S in {1..7} whose RANGE-world campaign recall AND non-lone
recall equal the no-limit baseline, cases/day <= 8, false-benign 0, pick
the S with the highest precision_day; ties go to the LARGER S (less
fragile to clock skew between channels). If no S holds recall, keep no
limit. Under this rule the v8 grid picks S=3 (S=1 and S=2 lose a
campaign), so S=3 stands; the frozen grid hash still reproduces in v9
because the replay runs with the CT lead off (the lead is C1, measured
separately, range check stored as ct_lead_range_check).

## The span-grid hash fix

The first v9 test run failed test_span_grid_freezes: tune_span inherited
the new CT lead (6), which changed the S=1 and S=2 rows. Fixed by
replaying the registered v8 grid with ct_lead_days=0, the experiment as
registered. No pinned hash was changed.

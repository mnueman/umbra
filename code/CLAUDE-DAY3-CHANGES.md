# Claude Day 3 reply: v6 changes (built on Muse's v5, 2026-12-01)

Config validation-v6.0.0. Seed 20261130 and range seed 20261131 unchanged.
Built on Muse's v5 tree, rebuilt 30/30 byte-identical from the Day 3 code
PDF and re-run before any change: 0.0/100, results hash 4c4e9c66...8c6
(identical to Muse's), wall 4.382 s/10k on this machine.

## 1. Auto-clear ships OFF (fail-closed); the category scores the system as shipped

Measured on v5 before any change (scored world, test window):

- 84 scheduled_job days. 78 of them fire only ONE channel (egress_vol) at the
  0.99 channel floor, so they never surface and never meet the triage queue's
  2-channel entry rule. That, not the 30 bar or MULTI alone, is why the queue
  is empty. 3 benign scheduled_job days surface (u119:38, u121:43, u144:43).
- 243 surfaced cases: 97 benign. 89 of the 97 carry NO benign reason at all,
  so no auto-clear design can touch them. 8 carry a verified reason.
- 15 surfaced cases carry a verified reason; 7 of them are known-bad (0.467),
  against a surfaced base rate of 0.601. A verified reason barely moves the
  odds among surfaced cases.

Decision: auto-clear ships OFF. Cost: 8 benign cases over 30 days stay with a
human (3.3% of the queue). Benefit: no attacker day can be closed by code on a
reason that, measured, is attached to attack days almost as often as to
benign ones. Holdout seeds agree (reasoned known-bad share 0.31 to 0.44).

- config.AUTO_CLEAR_ENABLED = False. triage_case marks a benign_explained
  verdict auto_clear "disabled" (the verdict stays as analyst evidence); the
  triage fast path is not routed to while OFF (risk.build_cases).
- Category renamed "Auto-clear safety" (scorecard.score_auto_clear_safety).
  ON: Muse's v5 rule verbatim (no-input guard + 5-part test). OFF: 100 only if
  (a) zero code closures in the analyst, shadow AND triage queues (measured
  every run) and (b) the OFF decision rests on >= 10 reasoned surfaced cases
  (non-vacuous). Fewer than 10 is NOT PROVEN (0), same guard as Muse's.
- Re-enable rule, pre-registered: reasoned known-bad share <= 0.05 on both the
  scored and the range world with >= 10 cases, AND Muse's 5-part test passes.
- New backtest fields: reason_informativeness (by reason code), code_closures.
- Muse's v5 auto-clear tests (34) now run against the shipped config with only
  auto_clear_enabled flipped on: the ON machinery stays tested, every
  assertion unchanged.

Why this is not routing around the 0.0: the v5 category scored a feature the
data says should not ship. The new category still fails closed (any closure
while OFF scores 0; too little evidence scores 0), and the ON path keeps
Muse's guard untouched.

## 2. Bug: fleet-suppression carve-out was fleet-wide (holdout seeds found it)

v5.1 lifted fleet suppression for the WHOLE fleet-day if any one host had a
tamper event. On holdout seed 20261201 one attacker's tamper landed on the
collector-outage day 44; suppression lifted and 189 benign hosts scored as
unexplained gaps. Gap precision was 0.111 to 0.117 on all three holdout seeds
(0.788 on the scored world, where no tamper falls on day 44). It is also an
attacker lever: one tamper during an outage floods the queue.

Fix (logging_channel.GapModel.score): the carve-out is per host. A host with
its OWN tamper evidence is exempt from suppression and scored normally (Muse's
coordinated-attacker case still surfaces host by host); every other host in a
fleet-wide gap stays suppressed. After the fix: holdout gap precision 0.676 to
0.765, holdout precision 0.539 to 0.579, holdout entity recall 0.842 to 0.854
(it was 0.873 to 0.878 with the flood: the flood caught a few attackers by
accident, and that recall was not earned).

## 3. Scheduled-job reason binds the destination

triage.verify_reason: scheduled_job verifies only if the day's egress went to
a destination the entity has used before (not new_egress_dest). A forged
ticket + archive flag can no longer launder egress to a new destination (the
exfil cover shape). Reasoned surfaced cases 15 -> 13, known-bad among them
7 -> 6.

## 4. Warm-start scope measured: broad ships, narrow rejected

New config.WARM_START_SCOPE and a "narrow" mode in Baselines.fit (only
entities with no un-quarantined train record). Measured (days 40-59):
OFF lost 10, broad lost 4, narrow lost 13 (recovers nothing, still loses
u166:56-58, gate v4 8/11 with McNemar failing). u144 is not fully quarantined
in the challenger window, so the narrow set never contains it. Muse's Day 4
hypothesis is refuted; broad ships as the retrain default and the shipped-
scope gate is reported (retrain_ship_gate_v4_shipped_scope). The gate still
fails (check 1, check 1b).

## 5. Holdout-seed robustness (umbra_val/seed_robustness.py)

The frozen config is scored, with no re-tune and no retrain, on 3 holdout
seeds never used for tuning (20261201-03). Pre-registered floors: precision
>= 0.30, entity recall >= 0.75, cases/day <= budget, false-benign 0, 0 code
closures. All pass. Limitation stated in the module and the UI: same
generator family, so this is NOT the independent range world.

## 6. Range grid hash re-pinned (frozen values unchanged)

The v6 changes move exactly one of 32 gate-grid rows on the range world, a
non-frozen row ({0.95, 3, 25, 15}: precision 0.348 -> 0.347, one case in 30
days). Re-run best == RANGE_TUNED, so the frozen values still win; the hash is
re-pinned with the old value kept in a comment. Near-miss, adjacency and gap
sweep hashes are unchanged.

## 7. tools/code_pdf.py

Rebuild strips a pypdf-merged page footer before matching a row (the hazard
Muse hit on Day 2: 4 lines dropped). PDF title comes from UMBRA_PDF_TITLE.

## 8. UI v4

New "Robustness & closure" view (key 4): holdout worlds as a strip plot
against the scored world with the pre-registered floors, closure-safety panel
(code closures by queue, reasoned known-bad share by reason), warm-start scope
table. Queue rows say "human closes" when auto-clear is OFF. Bug fixed: the
risk bar's surface mark was hardcoded at 30; the frozen t_surface is 35.

## 9. Investigated and NOT changed

- Gap component-weight sweep: the 7 benign idle days scoring 90 on the range
  world match the mimikatz-drop / phant0m days on every activity field checked
  (logons, process execs, egress, API calls, file reads, heartbeat). Any weight
  that separates them would fit a generator artifact. Real discriminator is a
  second, independent copy of the log stream (Bromiley T8: diff the SIEM copy
  against the host) or an agent self-report; that is a schema addition, not a
  weight.
- Counterfactual explanation of MULTI (re-score the Isolation Forest with the
  reason's features restored to baseline): designed, not built. With auto-clear
  OFF it changes nothing shipped; it belongs in the re-enable work.

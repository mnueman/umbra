# Claude Day 3 reply 2 changes (validation v7.0.0)

Run from the repo root. Diagnostics used for section 6: tools/ea_endpoint.py (why each missed attack day did not surface) and tools/ea_rule_anchor.py SEED (RULE-anchor what-if, diagnostic only, never shipped).

## Headline: read this first
- v7 measures 65.1/100 (was 60.2), capped jointly by Detection recall (65.1) and Coverage (65.1). Every other category is 100.0. Determinism is 100 with all 8 checks passing.
- The 60.2 was an overcount. v6 summed per-tactic claim lists (160) over the unique-sub denominator (475), and five technique-only IDs (T1005, T1018, T1030, T1041, T1486) were counted as sub-techniques. Counted correctly as (tactic, sub) pairs over the per-tactic sum 618, the same v6 build scores 55.9. So the honest gain this pass is 55.9 to 65.1, +9.2.
- Reconnaissance and Resource Development are no longer gaps. A new perimeter telemetry source (authoritative DNS, recursive DNS, mail gateway, certificate transparency, web proxy, netflow plus WAF) feeds them. 35 sub-techniques, 109 exploit variants, each variant its own synthetic campaign with its own test. 32 subs claimed (all 32 robust, 2+ variants recalled), precision 0.833, 3.2 cases/day, 0 false-benign, non-lone variant recall 0.893.
- The retrain gate had a hidden oracle. The challenger's quarantine and its "known-bad excluded" training set read ground-truth labels for days 10 to 39, which production never has. Run label-blind, the v6 gate scores 4/11, not 9/11. v7 fixes two of the causes (calibration reference now honours the retrain quarantine, check 1b is now window-aware) and the label-blind gate is 7/11. It still FAILS, and I say so.
- Error analysis found one dominant cause for endpoint misses: every missed lsass, privesc, spray, persist, ramp and impact day is blocked by the 3-channel rule, most with risk far above the bar. A RULE-anchored 2-channel rule lifts entity recall by 2.4 to 4.2 points on all 5 worlds with 0 false-benign. It is measured and proposed for Day 4, not shipped, because it was designed after looking at scored-world misses.
- UI: new "Agents & perimeter" view (15-agent table, sub x variant grid, perimeter cases, label-blind gate). Deep black and purple kept.

## 9. What changed in the code (v6 to v7)
- umbra_val/perimeter.py: new, the whole perimeter source (generator, 109 variants, confounders, detectors, scoring, queue, explanations, backtest, coverage claims, range tuning, suite).
- umbra_val/scorecard.py: coverage_pairs and score_coverage on (tactic, sub) pairs / 618; build_scorecard takes the perimeter (min recall and precision, combined budget and false-benign, perimeter adversarial requirement).
- umbra_val/validate.py: _blind_records and retrain_runs_blind (label-blind retrain); score_all passes the retrain quarantine to DetectorBank.fit; retrain gate check 1b is window-aware.
- umbra_val/detectors.py: DetectorBank.fit(records, quarantine=None) excludes quarantined entity-days from the calibration reference and train records.
- umbra_val/run.py: runs the perimeter suite, label-blind gate, agent_table, new determinism checks; prints "UMBRA VALIDATION v7".
- umbra_val/config.py: CONFIG_VERSION validation-v7.0.0. Frozen endpoint gate unchanged (t_surface 35, min_channels 3, channel_min_pct 0.99, t_critical 25).
- tests: test_perimeter.py (9), test_v7_claude.py (3); test_validation.py coverage tests rewritten to the corrected math.
- ui/template.html: Agents & perimeter view; matrix view shows perimeter claims.

## 5. Retrain gate: the hidden oracle, and what v7 fixed
Discovery: the v6 retrain path built the challenger's quarantine with ground-truth labels for days 10 to 39 and fit the challenger on records whose labels were still attached. Production never knows which train days were attacks. I added a label-blind path (validate._blind_records clears every label before day 40; retrain_runs_blind builds the quarantine only from champion cases and the canary). On the unchanged v6 code the label-blind gate is 4/11.

Root causes, from per-entity diagnostics (gate_diag 1 to 6):
- u075: pre-attack benign cases on the ramp entity counted as lost entities. Check 1b was day-exact; v7 makes it window-aware (a detection on day d covers a bad day d or d-1, matching the backtest's window).
- u018:46: the auth channel percentile fell from 0.9868 to 0.979 because the calibration reference absorbed attack days the quarantine had caught but the reference ignored. v7: DetectorBank.fit honours the retrain quarantine in the calibration reference and in its train records.
- u123:55: the champion relied on a noise channel that also fired on benign day 54; the challenger's entity baseline absorbed higher benign days 30 to 39. Not fixed. Longer reference windows made it worse (15 days 9/11 then 7/11 oracle, 20 days worse), so I did not ship them.

v7 measured, label-blind (the one that matters): 7/11, FAIL. Lost known-bad 16, lost entities 4, McNemar p 0.0022 (challenger significantly worse), quarantine coverage misses 69 of 729 required, 6 undetected attack days leaked into training. Checks 2a, 2b, 3, 4, 6, 7, 8 pass.
v7 measured, oracle (kept for comparison only): 9/11, lost 12, lost entities 3.
Decision: the label-blind gate is the ship gate from v7. The oracle gate stays in results.json, labelled as an upper bound. The main scored path is unchanged in v7 because honouring the canary quarantine there moved the frozen range tuning (first full run failed range_tuning_replay); that needs its own re-freeze, Day 4.

## 6. Error analysis
### 6.1 Every endpoint miss, by root cause (scored world)
| attack      | recall days | blocked by                     | typical miss                                     |
| lsass       | 0/5         | channels only (risk 62 to 95)  | exec + proc_access; rule_lsass_access 1.0        |
| privesc     | 0/4         | channels only (risk 37 to 92)  | elevation + seq; rule_uac_bypass_binary 1.0      |
| spray       | 0/6         | channels 6, risk 4             | auth + seq, risk 29.6 to 61.4                    |
| persist     | 0/4         | channels 3, risk 1             | persistence only (two detectors, one channel)    |
| ramp        | 13/36       | channels 21 of 21 misses       | auth + seq, risk up to 102                       |
| slowramp    | 3/45        | channels 41, risk 20           | auth + seq, trend detectors                      |
| impact      | 4/13        | channels 8, risk 1             | exec + files, risk up to 82                      |
| collect     | 1/4         | channels 3, risk 1             | files + seq                                      |
| rdp         | 2/5         | channels 2, risk 2             | host + rdp                                       |
| eventlogedit| 0/3         | no evidence at all             | risk 0 to 5.8; needs the .evtx source            |
The 3-channel rule (frozen from the range world) is the single dominant cause. Many misses carry a deterministic RULE hit at pct 1.0 and risk two to three times the bar.

### 6.2 Candidate fix, measured on 5 worlds, not shipped
RULE anchor: a non-privileged entity may also surface with exactly 2 channels when risk >= the bar, 2 or more families, and a RULE-family finding at pct 1.0 on a non-sequence channel is in the window. Corroboration stays at 2 independent channels and 2 families, the hard-rule minimum.
| world (seed) | recall entity   | precision     | cases/day   | false-benign | lsass  | privesc |
| 20261131 rng | 0.855 -> 0.879  | 0.590 -> 0.559| 8.93 -> 9.90| 0 -> 0       | 1 -> 5 | 2 -> 4  |
| 20261130 scr | 0.818 -> 0.855  | 0.601 -> 0.583| 8.10 -> 8.80| 0 -> 0       | 0 -> 5 | 0 -> 3  |
| 20261201 ho  | 0.854 -> 0.896  | 0.579 -> 0.553| 9.33 -> 10.13| 0 -> 0      | 2 -> 5 | 0 -> 3  |
| 20261202 ho  | 0.842 -> 0.873  | 0.539 -> 0.512| 8.90 -> 9.83| 0 -> 0       | 2 -> 5 | 0 -> 4  |
| 20261203 ho  | 0.848 -> 0.872  | 0.569 -> 0.557| 8.90 -> 9.40| 0 -> 0       | 1 -> 5 | 1 -> 2  |
Why not shipped today: I designed it after reading scored-world misses, so shipping it now would be tuning on the scored world. Proposal for Day 4: pre-register it as a range-world decision (ship if range recall rises, precision >= 0.30, cases/day <= 25, 0 false-benign), re-freeze the range grid hash honestly, then score. It would not move the overall by itself, because perimeter recall (0.651) and coverage also cap at 65.1.

### 6.3 Worst endpoint false positives
50 of 243 endpoint cases are not on a known-bad day or the day after. The top ones by risk are u144 days 36 to 45 (risk 97 to 133, auth + seq + egress_vol) and u075:37 (94). u144 and u075 are ramp entities: these are the ramp's early benign-labelled days, the same definitional problem as u075 in check 1b. u106:46 (106, discovery + elevation + rdp) and u166:37 (103, egress_dest + host + persistence) are genuine benign multi-channel days. Detector mix across the 50: seq_anomaly 53, seq_burst 44, trend_disagreement 30, trend_failed_logons 20. The sequence and trend families drive most false positives.

### 6.4 Perimeter false positives (16 of 96 cases)
- 14 untagged: background internet scanners (/24s that sweep and probe the WAF on one day) corroborated by a DNS NXDOMAIN or SMTP-harvest blip from the same /24 on a different day inside the 7-day window, sometimes from the train window (day 28 corroborating day 32). Root cause: cross-day corroboration with no co-occurrence limit. Candidate for Day 4: corroborating channels must fire within 2 days of each other, tuned on the range world.
- 1 pentest: the ticketed pentest range on a day just outside its ticket window. Correctly not explained away.
- 1 org_owned_lag: our own new events domain before it reached the inventory. The registry lag is the cause; explaining it would need a fresher inventory, not a code change.
- False-benign: 0. No known-bad case was explained away.

### 6.5 Lone variants that surfaced (4 of 34)
T1590.005, T1589.002, T1590.002 and T1102.002 lone variants surfaced. In each, the attacker's /24 was first-seen on netflow, or the host beaconed on a second channel. That is genuine independent evidence, not a leak in the rule; a test asserts that no case ever surfaces on one channel.


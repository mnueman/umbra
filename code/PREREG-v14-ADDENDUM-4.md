# Pre-registration v14, addendum 4 (Claude Opus 5.5, Dec 3 2026, night PT)

No em dashes. Written before any depth4 code ran on any world.

## P-DEPTH4: sub-technique depth for the four zero-coverage tactics

Measured before this addendum (scorecard of the P-REFREEZE-2 run, hash
200bf41b...): Discovery 0/15, Lateral Movement 0/14, Collection 0/24,
Impact 0/18 (tactic, sub-technique) pairs. Coverage 67.2 is the weakest
category and caps the overall.

Change: umbra_core/depth4.py holds cmdline-pattern content for those
four tactics (2 or 3 variants per sub, one frozen regex per variant,
>= 1 benign twin per sub), drafted from public detection content
(SigmaHQ process_creation, Atomic Red Team, ATT&CK procedure examples)
and reviewed before integration. Sub-technique IDs are the ATT&CK tactic
pages' lists (site v20.1; per-tactic counts equal the v19.2 denominators
in config.PER_TACTIC_SUBS) and are checked against the v19.2 revoked and
deprecated lists. Four RULE detectors, one per tactic
(rule_discovery_cmd, rule_lateral_cmd, rule_collection_cmd,
rule_impact_cmd), family RULE, channel exec, weight 1.5, emit one finding
per matched sub under its tactic. They do NOT join
RULE_ANCHOR_QUALIFYING (the surfacing gate is unchanged). A harness depth
world (seed offset 5600, dedicated salt) plants one variant day per
variant and one twin day per twin on clean entities, with the same fixed
corroboration bundle the exec_cred / impair / cov worlds use.

Claim rule (same as impair C3): a sub is CLAIMED iff its detector fires
on >= 1 of its variant days AND >= 1 variant day surfaces as a case
(lag <= 2 days) whose window or findings carry that detector's finding
for that sub AND the detector fires on 0 benign days in all 6 worlds
(scored, 3 holdouts, range, depth4) AND >= 1 twin was planted.

Drop rule (mechanical, decided now): a sub whose patterns fire on any
benign day in any of the 6 worlds is dropped (all its variants removed)
and reported; then the twin test is re-run once. No pattern is edited
after the first measurement.

Ship criteria for the detectors entering the scored pipeline (all):
1. After the drop rule, 0 benign fires in all 6 worlds.
2. Scored world vs the P-REFREEZE-2 run: false-benign 0; recall_entity
   >= 0.855; precision_day >= 0.528 (0.538 minus 0.01); cases/day <= 25.
3. Range grids: frozen values still win. If the grid hashes move (the
   rules fire on range-world attack days), they are re-pinned in this
   item and the old values kept in the comment history.
4. Determinism / replay 100 over two full runs with identical hashes.
5. Full test suite passes; new tests pin every variant matching its
   regex and every twin matching none.
Falsifier: 1, 2 or 4 fails. Then the four detectors are removed from the
DETECTORS table (the content module stays, unclaimed) and the result is
reported. Coverage counts only measured claims.

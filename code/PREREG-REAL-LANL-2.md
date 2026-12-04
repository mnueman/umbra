# Pre-registration REAL-LANL-2: P-PIVOT + P-FLEETGRAPH (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after REAL-LANL-1 (user recall 0.023 dev / 0.018
test) and after looking ONLY at dev users' labels (sha256(user) first hex
0-7). Test users' labels have not been read since REAL-LANL-1 was
recorded. Everything below is frozen before the one test measurement.

## What was learned on dev users (and how)

- Red-team events of dev users: 378, 333 of them from ONE source computer.
  The attacker logs on as many accounts from a few machines.
- Label-free ranking of every (source host, scored day) by
  new_accounts^2 / accounts (accounts the host served for the first time
  that day): the red-team source host's two big days rank 1st and 3rd of
  about 20,000 host-days.
- Per dev user-day, graph novelty against the FLEET's history separates
  red-team days by 10x to 100x (e.g. logon edges no account used before:
  >= 3 on 54% of red-team days vs 2.8% of other days). Existing
  vol_new_* detectors read the same counts as a seasonal z with MAD floored
  at 1.0, which rarely reaches the channel bar.

Honest limit stated now: the dev / test split is by USER, but the red team
is one campaign; dev and test users share attack machines. A host-level
signal found on dev users is therefore not independent of the test
users' attacks. The test number measures "same campaign, unseen
accounts", not "unseen campaign".

## Change (product code, umbra_core; log-source agnostic, needs only
## user + source host + destination host on 3002 events)

1. assemble: per-day fleet history (start-of-day state; today joins at
   day end; batch == streaming, tested):
   - pivot_src_new_accounts / pivot_src_accounts: among source hosts the
     account used for the first time today and that served the account
     for the first time, the one with the highest new^2 / total;
   - fleet_new_edges: (source, destination) pairs no account used before;
   - fleet_rare_dests: destinations new to the account that at most
     RARE_DST_MAX_ACCOUNTS = 2 other accounts ever used.
2. detectors (family GRAPH, raw = the count or new^2/total, calibrated
   against the fleet reference like every other detector, no new
   threshold): pivot_src_fanout (channel pivot), graph_new_src_hosts
   (auth_src), graph_new_dest_hosts (host_new), graph_fleet_new_edges
   (edge_fleet), graph_rare_dests (dst_fleet).
3. Gate, two narrow changes behind cfg flags (both default ON):
   - pivot_anchor_enabled: a pivot_src_fanout finding at the channel bar
     anchors the existing 2-channel rule exactly like a RULE at pct 1.0
     (risk >= bar, 2 families, exactly 2 channels, ancestry-disjoint).
   - pivot_budget_exempt: cases carrying the pivot channel are not cut by
     the per-entity daily case budget (25); the alert layer's global cap
     (10 per day) still bounds what a human is shown.
4. Two fixes found in dev error analysis (both generic):
   - every rarity detector scores 0 on an EMPTY value (34 of 85 dev false
     cases: no process / API / egress data, short history);
   - novelty against the entity's own history (graph_new_src_hosts,
     graph_new_dest_hosts) scores 0 for an entity with no baseline day
     (15 dev false cases); fleet novelty and pivot still apply.

Dev numbers that informed the freeze (full product path,
api.detect_records + alert layer, dev users only):
REAL-LANL-1 1 of 43 red-team users with a case; now 16 of 43 with a
case (0.372), 17 of 43 shown to a human in an alert (0.395); false case
days on dev users 1.47 per day (REAL-LANL-1: 0.67); alerts 1.87 per day
for the whole selection (2,098 users). Ablations on dev: without the
pivot anchor 15 of 43 alerted; with the per-entity budget unexempted
12 of 43.

## Measured once on test users (tools/real_lanl.py, same selection and
## windows as REAL-LANL-1 + AMENDMENT)

Criteria (all on TEST users unless stated), fixed now:
C1. red-team users shown to a human (an alert incident naming the user
    on a red-team day or the next day) / red-team test users >= 0.25
    (REAL-LANL-1: 1 of 55 had a case).
C2. red-team test users with a case >= 0.20.
C3. false load: case days on non-red-team test users <= 2.0 per day
    (30 scored days), and alerts <= 4.0 per day for the whole selection.
C4. synthetic harness: every scorecard category value identical to the
    v1.0 gate validation (results hash e4317a02...); the overall hash
    may change only if a manifest-only field (config hash) changes, and
    that is reported.
A miss on any criterion is reported as a miss; nothing is re-tuned on
test users afterwards.

Also reported, no criterion: user-day recall (measure 2, missing from
REAL-LANL-1), alerts per day, detectors on red vs other users, dev
numbers from the same run.

Synthetic harness: records built directly carry 0 in every new field, so
every scorecard category must be identical to the v1.0 gate validation
(hash e4317a02...); any difference is reported as a failure of this
criterion.

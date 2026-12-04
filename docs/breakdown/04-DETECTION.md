# 04. Detection: how a finding is produced

No em dashes. Constants quoted here are the shipped values in
`umbra_core/config.py` unless stated.

## 1. The idea: compare against three references

A quiet attacker with valid credentials produces no line that is bad on
its own. What changes is the pattern. Umbra compares each entity with:

1. **Its own history** (strongest): "this account never logged on from that
   machine". Needs a training window (default 30 days; 28 on LANL).
2. **Its peers** (team or role): "no other engineer does this". Works from
   day one, but only if peers really share a role.
3. **The whole fleet** (added Dec 4 as a first-class reference): "nobody in
   the company ever used this source-to-destination path"; "this machine
   just started logging on as 50 accounts it never used". Strong exactly
   where the first two are weak: an attacker moving through MANY accounts,
   each touched once or twice.

Plus known-bad rules, which need no history at all.

## 2. Turning a raw score into comparable evidence: calibration

Every detector computes a raw score (a robust z, a rarity, a count, a
probability) and that raw score is converted to a **percentile against a
frozen reference**, so scores from different detectors are comparable and
"0.99" always means "rarer than 99% of normal".

- The reference is built **out of sample** (split calibration, like split
  conformal prediction): a calibration baseline is fitted on the training
  window minus its last 10 days, and the reference is that baseline's
  scores on the held-out 10 days. Scoring then uses the full-window
  baseline. Why: v1 calibrated in-sample, which understated the tails;
  real out-of-sample scores then exceeded the 95th percentile far more
  than 5% of the time (measured, Day 2).
- The percentile is the fraction of the reference **strictly below** the
  score. Why: with "at or below", a sparse count that is 0 on 98.5% of days
  mapped 0 itself to the 98.5th percentile and fired on every record.
- A finding is kept at percentile >= 0.95 (`min_pct`); it counts toward
  corroboration as a channel only at >= 0.99 (`channel_min_pct`, tuned on
  the synthetic range world in v5).

## 3. The detector families (endpoint engine, 68 detectors)

| Family | What it measures | Method | Examples |
|---|---|---|---|
| FSR (first-seen / rare) | values this entity rarely or never used | smoothed rarity -log((count + 1) / (total + distinct + 1)) over the entity's history | rare_dest_host, rare_process, rare_api, rare_egress_dest, rare_persist_artifact, rare_elev_process |
| VOL (volume) | more of something than usual for this hour-of-week | seasonal robust z: (value - median) / MAD per entity and weekday bucket, MAD floored at 1.0; peer z when the entity has no baseline yet (cold start) | vol_failed_logons, vol_egress, vol_powershell, vol_discovery, vol_new_dest_hosts, vol_new_src_hosts |
| PEER | unlike the entity's peer group | robust z against the team (or org) distribution | peer_failed_logons, peer_egress, peer_discovery, peer_persist, peer_archive |
| MULTI | odd combinations that look fine one field at a time | Isolation Forest over the per-entity-day feature vector, 200 trees, pinned seed 1337, frozen snapshot | multi_entity_day (never counts as an independent channel: it reads every feature) |
| SEQ | unusual order of actions | transition probabilities over semantic categories per entity; burst windows of 8 transitions | seq_anomaly, seq_burst, seq_cred_then_lat |
| TREND | slow ramps that a baseline would absorb | Mann-Kendall z over the trailing 28 weekdays; long-vs-short disagreement (the long baseline still says anomalous while the short one already absorbed the ramp) | trend_failed_logons, trend_egress, trend_disagreement |
| RULE | known-bad content | deterministic patterns on every command line of the day, binary 1.0 | lsass access, log clearing, UAC bypass, credential access, masquerading, LOLBins, obfuscation, per-tactic depth content |
| GRAPH (Dec 4) | the auth graph against the FLEET | counts calibrated against the fleet reference | pivot_src_fanout, graph_fleet_new_edges, graph_rare_dests, graph_new_src_hosts, graph_new_dest_hosts |

Every detector has an **evidence channel** (the data source it reads; 28
channels). Two detectors on the same channel are not independent evidence
(vol_failed_logons and peer_failed_logons read the same number), and the
gate counts channels, not detectors (see 05). `DETECTOR_ROOT_EVIDENCE`
records the exact record fields each detector reads, so ancestry checks can
prove two findings share no root data.

### 3.1 The fleet-graph detectors in detail (P-PIVOT, P-FLEETGRAPH)

Found on LANL dev users only (labels of the held-out users were never read
while building it):

- 333 of the 378 dev red-team events came from ONE source computer. The
  attacker logs on as many accounts from a few compromised machines, and
  each account sees only one or two events. Per-account anomaly cannot see
  that; the pattern lives at the machine.
- Ranking every (source host, day) by `new_accounts^2 / accounts` (accounts
  the host served for the first time that day, squared, over all accounts
  it served) put the attacker machine's two big days at rank 1 and 3 of
  about 20,000 host-days, with no labels. The square over the total is what
  pushes busy servers down: a domain controller adding 46 new accounts out
  of 1,294 scores 1.6; a machine where 50 of 51 accounts are new scores 49.
- `pivot_src_fanout` gives every account that logged on from such a machine
  (for the first time, and newly served by it) a finding in its own channel
  ("pivot"). On dev it fired on 26% of red-team days and on 3 of 23,483
  other user-days.
- Fleet novelty (edges and destinations nobody used) separated red-team
  days 10x to 100x on dev. The existing `vol_new_*` detectors read the same
  counts as a seasonal z with MAD floored at 1.0, so one to three new hosts
  on an entity whose median is 0 never reached the channel bar; the GRAPH
  detectors read the raw counts against the fleet reference instead.
- All fleet history is computed from the state at the START of each day
  and updated at the end, so batch and streaming give identical records.

### 3.2 Two statistical fixes found on real data

- **Empty is not rare.** A source with no process / API / egress data made
  rare_process, rare_api and rare_egress_dest fire together on every
  entity with a short history (an empty value it had rarely "seen"). Every
  rarity detector now scores 0 on an empty value (34 of 85 LANL dev false
  cases).
- **Own-history novelty needs a history.** An account with no baseline day
  sees everything as new. graph_new_src_hosts and graph_new_dest_hosts
  score 0 for such accounts (15 dev false cases); fleet novelty and pivot
  still apply to them.
- **Rarity of the rarest of k values (Sidak).** rare_process reports the
  rarest of the day's distinct processes; with dozens of processes a day,
  "some process is rare" is likely by chance. The probability is corrected
  as p' = 1 - (1 - p)^k for k distinct processes; k <= 1 leaves the score
  unchanged. Measured on LANL with process data: the uncorrected detector
  "added" 5 red-team accounts at 3x the false cases; corrected, the gain
  disappeared (a negative result, recorded).

## 4. The event-level engine (`agnostic.py`, 27 detectors)

Reads events directly, needs no per-entity history, each detector with
frozen thresholds and declared field needs:

- network: NET_BEACON, WEB_BEACON (periodicity, coefficient of variation
  <= 0.35 over >= 20 connections, rare destination in the fleet), NET_VSCAN,
  NET_HSWEEP (ports / hosts per source vs its own p95 and a floor),
  NET_EXFIL, WEB_EXFIL, NET_DENY_FANOUT, WEB_INTERNAL_FANOUT, WEB_IMDS (cloud
  metadata access), WEB_VULN_PROBE, WEB_CLUSTER_API;
- authentication: AUTH_SPRAY (many accounts, few failures each, one
  source), AUTH_SPRAY_DIST (distributed), AUTH_BRUTE;
- cloud and SaaS: API_SENSITIVE_RARE (first use by the identity of a
  sensitive operation: GitHub org changes, Kubernetes secrets / exec /
  bindings / tokens, cloud access keys, policy attachment, trail stops, MFA
  removal), API_BULK_OBJECT_READ, API_BULK_REPO, API_MASS_DESTROY;
- Linux: LINUX_CMD_RULE, LINUX_SECURITY_STOP, LINUX_SENSITIVE_PATH;
- rules: DEVICE_CMD_RULE (network device commands), SIGMA_RULE and
  SIGMA_VIEW_RULE (97 SigmaHQ Linux rules through a deterministic Sigma
  evaluator that passed 223 of 223 of SigmaHQ's own regression events when
  it was built);
- support-only novelty and time: NOVEL_SOURCE (first-seen external source
  and its /24 vs the org baseline), NOVEL_COUNTERPARTY, OFF_HOURS. Support
  families never open a case alone; they corroborate.

Event-level cases open on a RULE-family finding, or on two or more
families, with a claim-capable finding (support-only families together
claim nothing).

## 5. The perimeter engine (`perimeter.py`, 39 detectors)

Scores actors at the edge that are not internal entities: external
networks, domains, mail senders, external accounts. Same calibration and
corroboration discipline, its own channels, a co-occurrence span for
corroborating channels, verified against a parity test on about 5.1 million
events. Wired into `api.detect_events` in v14.1.

## 6. The LOGGING channel (telemetry gaps)

Silence can be the signal: a host that stops logging while its agent is
alive, a forwarder that drops records, a log cleared. A frozen expected-
volume model scores gaps per entity-day; fleet-wide gaps are suppressed
(outages are not attacks); a gap above the bar adds risk and counts as the
"logging" channel, and a narrow exception lets a gap plus specific
corroboration (a log-clear rule, a privileged action, an unexplained gap on
a critical asset) surface a case. It needs a source-health feed from the
log pipeline (measured: without it synthetic recall fell 0.855 to 0.770).

## 7. Training data hygiene

- Baselines train only on the training window; analyst-confirmed malicious
  entity-days never train a baseline, a calibration reference or the gap
  model.
- A retrain quarantine excludes entity-days flagged as suspicious (slow
  ramps, trend detectors) from the next baseline, so an attacker cannot
  slowly teach the model that the attack is normal. Retrains are releases:
  a gate compares the challenger to the champion before it ships (it fails
  closed).
- Medians move at most 25% per refresh (poisoning guard).

## 8. Determinism of detection

Every statistic is a pure function over sorted inputs; the Isolation
Forest uses a pinned seed and a frozen snapshot; thresholds and the tuning
grid are hashed into the manifest; cross-process runs with different hash
seeds and a Linux container give identical bytes (tested on every
release).

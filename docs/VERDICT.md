# Umbra v1.0: verdict

No em dashes. Every number here was measured on the code tree named below;
every claim points to the file that holds the evidence. Written for Moses
and for the agent that integrates Umbra.

Code tree: code/ tree e7f6232ddc1fc39261457911c2587d13cba5487a (git rev-parse HEAD:code). Synthetic validation results hash (two identical runs):
e4317a02a43e7b85c3b38b17c0ccc533450f83013bc252af9c08da4bb0c704f0.

## Why

What Umbra does that a typical SIEM rule pack or single-model anomaly tool
does not, by design (each item is code you can read, and tested):

1. Anomaly first, against each entity's own history. Quiet attacks in vague
   logs (valid accounts, no malware) are looked for as departures from what
   that user, host, service, author or device normally does, not by
   signatures. (Measured on LANL: the departures show up on red-team users,
   but the current gate rarely lets them through; see Limits.)
2. Corroboration before a human sees anything: two or more independent
   evidence families per case, then one alert economy over ALL groups
   (security, SRE, code, network): deduplicated incidents, escalation only
   on new evidence, a hard cap of 10 alerts per day, the rest in a digest.
3. Determinism as a contract: same input, same bytes out, across processes
   and machines (pinned seeds, canonical ordering, hash-pinned config,
   record / replay for the LLM). Every run carries a manifest of hashes.
4. Code scores; the LLM only explains and can only escalate. For every
   engine's cases the model's verdict can raise a case to a human and
   never lower a score, close a case or take an action.
5. Log-source agnostic for real: an unknown format is profiled, a field
   mapping is proposed with reasons, a human approves its hash, and only
   the detectors that source can support are turned on (each OFF detector
   says which field is missing).
6. Pre-registered measurement: every change that moved a number has a
   hash-pinned pre-registration written before the measurement, and the
   failures are kept in HANDOFF-NOTES.md.

## Measured

Synthetic harness (security, 10 categories, weakest caps the overall;
docs/STATE.md): detection recall 82.6, false-benign 100.0 (0 of 314
known-bad cases cleared), case budget 100.0 (13.5 cases/day vs 25),
determinism 100.0, precision at budget 100.0, adversarial 100.0, auto-clear
safety 100.0, coverage 75.2 (all 15 tactics live; 312 of 618 tactic /
sub-technique pairs), log-source agnostic 72.7, efficiency 83.6 (CPU time, 5.98 s per 10,000 events vs a 5.0 s target).
Overall 72.7 (weakest: log-source agnostic 72.7).

Determinism: identical bytes across 3 Windows processes with different hash
seeds and a Linux / Python 3.13 container (gate evidence xproc.json); two
full validations give the same results hash (e4317a02a43e7b85c3b38b17c0ccc533450f83013bc252af9c08da4bb0c704f0).

Unknown logs (synthetic formats the code had never seen): 16 security
formats, pre-registered, judge 6/8 once (14/16 total, bar 13); after fixes
16/16 mapped and 15/16 produce events (DHCP is context only). SRE 4/4 and
network 4/4 after fixes. A spray in a never-seen format becomes an alert,
60 quiet days give at most 1. 139 hostile-input cases plus CLI garbage files:
no crash.

Real public data: OTRF technique recall 0.326 (test split), Splunk 0.124,
CTU-13 0 of 15, open-source code review 0.07 to 0.53 alerts per day.
LANL 2015 (quiet attacks with history, 98M real authentication events, 2,098 users): after P-PIVOT + P-FLEETGRAPH (PREREG-REAL-LANL-2, frozen before scoring), 23 of 55 red-team TEST users (0.418) reached a human in an alert and 22 of 55 had a case (0.400), at 0.87 false case-days per day on test users and 1.87 alerts per day for the whole selection; REAL-LANL-1 on the same users was 1 of 55. Dev users: 17 of 43 alerted. Dev and test share one red-team campaign (stated in the prereg).

Moses's own source types (Dec 4; he never processes Windows event logs):
- Identity / authentication (LANL, above): 0.418 of red-team test users
  alerted.
- Kubernetes audit (real kube-apiserver in a k3s lab, Metadata level,
  PREREG-REAL-K8S-1 and -2): stolen CI identity alerted on every attack
  day; on fresh judge logs 4 of 5 techniques found per attack day (secrets
  listing, exec, token minting, cluster-admin binding); 0 false alerts on
  24 other identities. The privileged hostPath pod is invisible at
  Metadata level (needs Request-level audit for pods).
- Linux auditd (Splunk attack_data, PREREG-REAL-LINUX-1): real auditd forms
  now parse (before, 17 of 23 dev recordings produced no events); technique
  recall 0.65 dev, 0.27 on the 37 test recordings (bar 0.40: FAILED; the
  test half is mostly techniques the rules do not cover), off-label median 0.
- Cloud audit (AWS CloudTrail, Alibaba Cloud ActionTrail management and
  data events): ActionTrail was not recognised before; now parsed, with
  vendor-neutral control-plane and object-storage detectors. Synthetic
  only: the planted attack alerts (compromised RAM user "malicious"), 60
  quiet days give 0 cases. No public labelled cloud-audit dataset with
  benign background exists.
- Network flows: no fair public benchmark with history (CTU-13 captures are
  hours long; LANL flows lack a clean baseline period).

Alert load: hard cap 10 per day across all groups, deduplicated incidents,
digest for the rest (umbra_core/alerting.py).

Speed: 17,505 raw lines per CPU second end to end (security, real Windows
events); SRE intake 61,401 lines/s; network 89,124; unknown-format scan +
apply about 60,000 lines/s.

## Limits

Stated plainly; each is measured or a known design boundary.

1. Quiet attacks with history (LANL): 0.418 of red-team test users reach
   a human (was 0.018 before REAL-LANL-2); 58% are still missed, mostly
   accounts the attacker touched once or twice from a machine that did not
   pivot widely that day. Dev and test share one campaign.
2. Windows event logs are out of scope for Moses's deployment (never
   processed there); the Windows benchmarks below are kept for the record
   only. Real attack data, loud attacks: technique recall 0.326 on held-out OTRF
   Windows recordings (bar 0.35, missed) and 0.124 on 120 Splunk attack
   datasets (bar 0.30, missed). Short captures with no history are the
   worst case for an anomaly engine; misses are dominated by quiet lateral
   movement. These are the numbers to beat, not to hide.
3. Vague network flows with no history: 0 of 15 infected hosts on CTU-13
   (peer anomaly ranks louder benign hosts first). Without history it is
   mostly rules; with history (LANL, item 1) the signal appears but is
   rarely corroborated, so history is necessary, not sufficient.
4. No head-to-head comparison against commercial products was run (none
   can be run here). "Best on the market" is therefore not a measured
   claim; this file only claims what was measured.
5. Synthetic scorecard 72.7 overall (weakest: log-source agnostic 72.7):
   it is a harness that measures behaviour against planted attacks, and
   real data showed it overstates real recall.
6. Volume: single process, about 17,500 raw Windows lines per CPU second
   end to end (about 1.5 billion lines per core per day); the event-level
   engine holds every event it is given in memory, so billions per day means
   partitioning by day and source (the streaming assembler does this for
   the endpoint engine) or pre-filtering in the SIEM (Sigma export, 98
   rules).
7. SRE and network groups: no public labelled dataset fits them; they are
   measured on synthetic worlds and on unknown-format intake only.
8. Unknown formats: 16 never-seen security formats map right after fixes,
   but a fresh test of the final version needs formats nobody has looked
   at (Moses's own logs). Numeric result codes give status "unknown".
9. The LLM layer is tested with fake providers only; no real model was
   called in this project (that needs Moses's credentials, on his machine).

## Bottom line

What can be said with evidence: Umbra is complete as an integration
package (every group log-source agnostic, every input path hardened
against hostile and unknown logs, one alert economy, a deterministic
contract that holds across processes and operating systems, an LLM that
can only escalate, a release with verified manifests), and its design
choices (anomaly against each entity's own history, corroboration before
alerting, a hard daily alert cap, pre-registered measurement) are the
right ones for quiet attacks in vague logs.

What cannot be said: that it is the best detection tool on the market.
That claim needs a head-to-head comparison on the same data, and the
public real-data numbers above show detection on short, history-less
captures is still weak. The decisive test is Moses's own environment,
with real history and real context (roles, change tickets, asset
criticality): run it there with docs/RUN-ON-YOUR-LOGS.md section 5 ("How
to judge it on your logs") and judge it on alerts per day and on what it
catches that the current tools miss. The LANL result names the next
engineering step: the corroboration gate holds back real signal on quiet
attacks (2x to 8x enrichment, 2% recall); any change there is tuned on the
LANL dev users and judged once on the test users, per the prereg.

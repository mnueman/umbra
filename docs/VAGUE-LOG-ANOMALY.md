# Anomaly detection in vague logs (design and measured state)

Moses (Dec 4 2026): "we also need to think about how we can detect and
build determinism with log sources that don't scream malware like the ones
we're going to receive. You're not going to see Mimikatz getting
downloaded or Metasploit. That's why our form of detection is via anomaly.
Which with these can be very vague network logs where we see irregular
patterns."

No em dashes in this file.

## 1. What "vague" means here

Network flows, DNS, proxy, firewall and authentication logs where the
attacker uses legitimate tools and valid accounts. No single line is bad.
The evidence is a CHANGE in pattern: an entity doing something it has
never done, more than it ever does, at a rhythm it never has, or unlike
every peer that does the same job.

## 2. The three references an anomaly needs (in order of strength)

1. The entity's own history (per-entity baselines over a frozen training
   window, e.g. 30 days): "this host never talked to that network",
   "this account never logged into servers". Strongest, because the
   comparison is to the same machine or person. Needs history.
2. Its peer group (role-matched peers in the same window): "no other
   workstation does this". Works from day one, but only if peers really
   share a role; mixing servers, P2P clients and workstations hides the
   attacker among loud but benign hosts (measured on CTU-13, section 4).
3. Fleet rarity: "nobody else ever contacts this destination". Weakest
   alone, useful as a second family.

A case needs 2 or more INDEPENDENT families (breadth, failure,
periodicity, rarity, volume, sequence), which is what keeps vague-log
anomaly from flooding the queue; the alert layer (INTEGRATION.md 5g) then
deduplicates and caps.

## 3. Determinism in anomaly detection

Same logs in, same alerts out, always:
- baselines are computed on a fixed training window and frozen (hashed in
  the run manifest); never updated silently by new data;
- every statistic is a pure function with sorted iteration (no
  set-order or hash-seed dependence; cross-process hash seed tested);
- models with randomness (the Isolation Forest) use a pinned seed and a
  frozen training snapshot;
- thresholds are versioned config (config_sha256 in the manifest); the
  tuning grid's own hash is pinned and re-frozen only by a pre-registered
  change (PREREG-REAL-2-REFREEZE);
- the LLM never scores; it explains a case after code decided it.

## 4. What real data has shown so far

| Benchmark | What it tests | Result |
|---|---|---|
| OTRF Security-Datasets (109 Windows recordings) | loud attacks, rule content | technique recall 0.174 -> 0.326 on test after REAL-2; off-label findings 5 -> 1 per recording |
| CTU-13 botnet flows (5 scenarios, hours each) | vague network flows, no history | onboarding needed two fixes (slash dates, Argus byte columns); peer anomaly then finds the most extreme hosts in a busy university network (P2P clients, scanners labelled "background"), not the lab bots, which rank 4 to 30 of about 100 on every feature. 0 of 15 infected hosts surfaced. |

The CTU-13 result is the honest core of the problem: without history and
without role-matched peers, "most unusual host" is not "compromised
host". That is a property of the data, not a tuning gap, and it was not
tuned around on five infected hosts.

## 5. Next, in order

1. LANL 2015 (58 days of real enterprise authentication with labelled
   red-team compromises; needs Moses's registration): per-entity history,
   the reference that should work. Measure: compromised-account and host
   recall at a fixed alert budget, time to detect, false alerts per day.
2. Role-matched peer groups, deterministic: group hosts by behaviour
   profile (client vs server, service mix, subnet) from the training
   window, frozen; compare each host only with its group.
3. Then apply both to flows (CTU-13 test scenarios, held out) and DNS /
   proxy logs.

## 6. What your environment must supply for this to work

History (a training window before alerting starts), the role context the
data cannot infer (asset inventory: which hosts are servers, scanners,
P2P-allowed), and change records (planned work is not an anomaly). The
code accepts all three today (registries, context source, change
tickets); the more of them exist, the higher the precision.

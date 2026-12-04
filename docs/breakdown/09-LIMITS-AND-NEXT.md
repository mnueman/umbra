# 09. Limits, open decisions, and what comes next

No em dashes.

## 1. What cannot be claimed

- **"Best detection tool on the market."** No other product was run on the
  same data. The claim needs a head-to-head test; the right one is Umbra
  next to Moses's current tools on his real logs for a few weeks, counting
  what each catches and how many alerts per day each produces.
- **Cloud audit detection quality on real attacks.** No labelled public
  data. Only parsing and a synthetic planted attack are shown.
- **Network-flow detection with history.** Untested in the way that
  matters; the only flow benchmark (CTU-13) has no history and Umbra found
  0 of 15 bots there.
- **Generalisation beyond one campaign on LANL.** Dev and test users share
  attack machines.

## 2. Known gaps, ranked by expected value

1. Network flows with history: CSE-CIC-IDS2018 (public, days of benign
   traffic then labelled attacks) is the fair benchmark to run next.
2. Linux coverage: at jobs (T1053.002), base64 decoding (T1140), hidden
   files (T1564.001), split exfiltration (T1030), password-store searches
   (T1555.005), doas; judged on fresh recordings (the current test half is
   used).
3. Kubernetes pod specs: privileged / hostPath / hostNetwork pods need
   Request-level audit for pods; detection then judged on a fresh lab run.
4. LANL: 58% of red-team accounts still missed, mostly accounts touched
   once or twice from a machine that did not pivot widely that day. Lead:
   processes almost no other account runs (6.8x lift on dev) as a fleet
   feature.
5. Single-signal quiet attacks (a spray alone, slow exfiltration alone)
   stay on the watchlist by design.
6. The endpoint engine's fixed technique labels appear on cloud users
   (T1003 / T1059 from generic detectors): harmless but misleading in the
   incident view.

## 3. Open decisions for Moses

- When real attack volume exceeds the 10-alert cap, what gives? (Today:
  code-verdict malicious goes over the cap, counted; other incidents wait 2
  days and expire into the digest, counted.)
- Whether to enable auto-clear for any detector pack after a shadow period
  on his data (designed, measured unsafe on synthetic, OFF).
- Audit policy levels on Kubernetes (Request for pods) and auditd watch
  rules (sudoers, profiles, authorized_keys, cron, systemd, ld.so.preload,
  pam.d) so the detectors have the data they need.
- Whether to run labelled cloud attack simulations (for example Stratus Red
  Team) in a sandbox account to measure cloud detection.

## 4. What the integrating environment must supply

- History: a training window (about 30 days) before alerting starts. The
  anomaly engine is built for it; without it, it is mostly rules.
- Context: asset roles (servers, scanners, critical assets, privileged
  accounts), change tickets, approved tools, maintenance windows. Each
  raises precision; the code accepts them through registries and the
  context source adapter.
- A source-health feed from the log pipeline (per entity, per day) for the
  logging channel.
- An LLM provider if explanations and escalation reviews are wanted (the
  Claude adapter is ready; wrap it in record / replay).
- Its own transport, storage, case system and executors behind the
  adapters.

## 5. How to judge Umbra on real logs (the decisive test)

1. Onboard each source (`api.onboard_source`); review and approve any
   proposed mapping by its hash; read the list of detectors OFF and why.
2. Feed 30 days of history, then run daily.
3. For a few weeks, count per day: alerts, alerts an analyst would have
   wanted, incidents your current tools raised that Umbra did not, and the
   reverse.
4. Run red-team or purple-team exercises with recorded times on the real
   environment; measure detection the same way as LANL and the Kubernetes
   lab (alerted on the attack day or the next, false alerts per day).
5. Keep the pre-registration habit: write the criteria before looking.

docs/RUN-ON-YOUR-LOGS.md has the step-by-step commands.

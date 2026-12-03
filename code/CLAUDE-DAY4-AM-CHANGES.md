# v12 changes (Claude, Day 4 3 AM reply, 2026-12-03)

Base: Muse's v11 (Day 4 PM), rebuilt byte for byte from the code PDFs and
re-verified before any change (268 tests pass; validation 65.1, weakest
Detection recall, hash 2060c91e..., exactly Muse's number).

## TOP PRIORITY: log source agnostic onboarding (Moses, Dec 2 2026 4:06 PM)

Moses, verbatim: "This should be the top item. Ultimately, I am going to
have teams or whatever come to me with whatever their log sources is... it
could be anything... every TTP needs to be able to fire, if it's
applicable... It scans over whatever the hell log source or log type it
is. It says, okay, these are the TTPs that we can detect via the logs...
those modules for the agent is turned on... Make sure that you add that to
the documentation to where when we send that back to Muse, it knows that
that is a top priority."

What v12 builds for it (all deterministic, no LLM):

1. `umbra_val/infer.py`: onboarding for a format Umbra has NEVER seen.
   Sniffs the container (json, kv, csv/tsv/psv/ssv, syslog, syslog_kv,
   freetext), votes value types per field, reads key names through a
   lexicon, names header-less columns by position, drops constant fields,
   and proposes an OCSF mapping with a reason per role. The mapping has a
   sha256; `apply_mapping` REFUSES unless the approval equals that hash
   (an analyst approves a mapping, and any later edit voids the approval).
2. `umbra_val/agnostic.py`: 18 detectors (17 before AUTH_SPRAY_DIST) written against OCSF attributes
   only. Each declares the classes and attributes it needs; `match` turns
   on only the detectors whose attributes are present on at least half of
   events, names every off detector with the missing attribute, and lists
   the agents on and the sub-techniques claimable. Cases keep the Umbra
   rule: a claim-capable finding plus a rule family or 2+ families.
3. `umbra_val/sources_synth.py`: five synthetic sources in formats the v11
   tree had never parsed (AWS-style header-less VPC flow, FortiGate-style
   kv, network-device RFC 5424 kv, GitHub-style org audit JSON, web crawler
   JSON), each with planted attacks, evasive variants, labelled benign
   twins and unlabelled hard-benign bait.
4. `umbra_val/agnostic_eval.py` and a new scorecard line, "Log-source
   agnostic": 100 x min over the five sources of min(case precision, case
   recall), forced to 0 if the mapping is unstable across re-scans or the
   real public OpenSSH log disagrees with the hand parser.

Measured (seed 20261205, identical in two processes): line = 72.7, worst
fortigate/vpcflow (precision 0.727). Detector recall 1.0 on all five;
case recall 1.0 on four, github 0.9. Rule fires on labelled twins: 0.
Real public data: 16 loghub logs scanned; OpenSSH and Linux onboard to
authentication and turn on spray/brute; 7 formats yield 0 events and
claim nothing (safe degrade).

## Other changes

- Muse finding (a), wall clock leaked into the results hash: fixed.
  The hash now covers overall/weakest recomputed WITHOUT Efficiency
  (`results_hash_rule` v2). Efficiency is still reported.
- R10 (source-keyed spray re-model) done as AUTH_SPRAY: per source plus a
  /24 key (a spray split across 10 addresses of one /24 evaded per address
  0/10, now caught). Agrees 6/6 with the hand parser on real OpenSSH.
- AUTH_SPRAY_DIST (agnostic-1.1.0): fleet-level distributed spray, shape
  from Splunk's public "Detect Distributed Password Spray Attempts" and
  MITRE DET0487 (10 minute windows, more than 30 accounts and 30 sources,
  at or above mean + 3 sd of the baseline). Closes the botnet gap; never
  opens a case alone (fleet entity, one family). 0 fires on real OpenSSH
  and Linux logs.
- Beacon persistence mode (agnostic-1.2.0): a rare external destination
  that one source reaches in 16+ distinct hours of a day fires whatever
  the sleep law. Exponential sleeps (mean 600 s) passed the CV bar 0/20,
  now 20/20; mean 3600 s 12/20. No new false positive on four seeds.
- infer-1.0.1: a date column is no longer dropped as constant when the
  sample covers one day (found: a 2000-line FortiGate sample lost its
  date). Samples of 500, 2000 and 5000 lines now give the full-file
  mapping on all five sources.
- CONFIG_VERSION validation-v12.0.0; 14 new tests in tests/test_v12_onboarding.py.

## Not done (next)

R7 re-registration, R11, Sysmon/PowerShell parsers, coverage ranks 18-20,
the scored-world endpoint spray re-model. See the report.

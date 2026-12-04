# 03. Log sources: how Umbra stays log-source agnostic

No em dashes.

## 1. The requirement

Moses (Dec 2 2026, his top priority): teams will come to him with "literally
anything... a web crawler, a router, switches, audit trail logs, Kubernetes
logs... it scans over whatever the hell log source or log type it is. It
says, okay, these are the TTPs that we can detect via the logs... those
modules for the agent [are] turned on... because I can't say that for
every log source, you're going to be able to catch or find every TTP."

## 2. The three mechanisms

### 2.1 One vocabulary (normalisation to OCSF)

No detector ever reads a vendor format. Every source is translated into a
small set of facts per event, following the Open Cybersecurity Schema
Framework (OCSF) classes: authentication (3002), process activity (1007),
file activity (1001), network activity (4001), HTTP (4002), DNS (4003), API
activity (6003), scheduled job (1006), log clear (1008), configuration
change (5019), and a few attributes per class (user, host, src_host,
src_ip, dst_ip, process, cmd_line, api_operation, status, ...).

Why: a detector written against "account X authenticated from source S to
destination D" works on Windows logons, Okta sign-ins, sshd lines, VPN logs
and the LANL dataset without a line of change. The LANL work on Dec 4 is the
proof in practice: the fleet-graph detectors need exactly three facts (user,
source host, destination host) and nothing vendor-specific.

### 2.2 Unknown formats (`infer.py`): propose, never guess silently

For a format the code has never seen:

1. Sniff the container (JSON lines, CSV with or without header, TSV,
   key=value, W3C extended with #Fields directives, syslog-like text).
2. Type every field from its values (IP, timestamp in many forms, epoch,
   user, DOMAIN\user, email, URL, FQDN, path, port, numeric, enum) and from
   its name tokens (camelCase, snake, dotted, vendor prefixes stripped).
3. Propose a mapping from fields to roles (time, user, src_ip, dst_ip,
   operation, result, host, ...) with the reason for each choice and a
   `needs_review` list for anything ambiguous (for example day/month order
   in slash dates when the data cannot decide).
4. Hash the mapping. `apply_mapping` produces events only when given that
   hash: a human approves a specific mapping, and an edited mapping is
   refused.
5. Free-text results ("authorized", "not authenticated", numeric codes)
   map to success / failure only with evidence; a numeric code with no
   evidence gives status "unknown", never a guessed success.

Why a human approval by hash and not an LLM mapping applied
automatically: a wrong mapping silently corrupts every detector downstream
(for example a destination IP read as a source IP). A mapping is a small
reviewable artifact; reviewing it once per source is cheap; an LLM may
suggest, code validates, a human approves.

### 2.3 Capability matching: switch on only what a source can feed

Every detector declares the event classes and attributes it reads (and the
share of events that must carry each attribute). `api.onboard_source` and
`agnostic.match` measure what a source actually emits and turn on exactly
the detectors it can support. Every detector left OFF is listed with the
missing field named (for example "4001.dst_port (0.00 < 0.5)"). The
capability gate also lowers nothing silently: if a source can only produce
a few evidence channels, the gate reports it rather than pretending.

Why: Moses said it directly; claiming a technique a source cannot show is
worse than admitting the gap, because people stop looking where they think
they are covered.

### 2.4 Hostile and malformed input

Parsers and the sanitizer never crash on garbage: 139 hostile-input fuzz
cases plus CLI runs on non-UTF-8 and binary files are part of the test
suite. Real data found real crashes that synthetic data never would (for
example auditd's `argc=73` being hex-decoded into the letter "s"), and each
became a test.

## 3. Moses's own source types, one by one

### 3.1 Identity / SSO / authentication logs

- Parsed: Okta, Linux auth (sshd, sudo, PAM), Kubernetes and cloud
  sign-in events, CEF / LEEF auth records, any unknown format through
  `infer.py` (Duo-style JSON tested end to end).
- Detection: per-account history (new source hosts, new destinations,
  volume of failures), fleet graph (logon edges and destinations nobody
  used, pivot machines that newly serve many accounts), sprays and brute
  force (event-level), first-seen external sources (NOVEL_SOURCE).
- Measured on LANL 2015 (98M real events): see 08-RESULTS.md.

### 3.2 Linux / SSH / auditd

- Parsed: auditd in raw form (`msg=audit(1722950859.318:7037):`, hex
  encoded values) and interpreted form (`msg=audit(04/16/2025
  10:15:35.891:100246) :`, names instead of ids, as written by `ausearch -i`
  and the ENRICHED log format). Before Dec 4 the interpreted form, and every
  recording without an EXECVE record, produced no events at all.
- A process event is built from EXECVE when present, else from PROCTITLE
  (the process's full command line, hex or text), else from a SYSCALL
  execve record (exe, comm); the executable's full path is kept.
- Every audit record also becomes a "rule view" (its own field names: type,
  a0, name, exe, key, ...) for Sigma auditd rules.
- Detection: Linux command rules from ATT&CK (reverse shells, download and
  execute, history clearing, destruction, audit and firewall tampering,
  /etc/shadow access, sudoers NOPASSWD, authorized_keys writes as strong
  rules; useradd, usermod into admin groups, crontab edits, kernel modules,
  shell profile edits, clipboard tools, key searches, setuid, systemd units
  as routine-admin rules needing corroboration); security-service stops
  (auditd, firewalls, AppArmor / SELinux, EDR / AV agents); activity on
  sensitive paths; 97 SigmaHQ Linux rules (DRL 1.1). Every Linux rule fires
  only on the FIRST use by that identity in the scored window, so an admin
  who adds users every week is not flagged for it.

### 3.3 Cloud audit logs (AWS CloudTrail, Alibaba Cloud ActionTrail)

- CloudTrail: parsed; since Dec 4 the caller IP (`sourceIPAddress`) and user
  agent are kept (they were dropped, which disabled new-source and spray
  logic on CloudTrail).
- Alibaba Cloud ActionTrail (management AND data events): NOT recognised
  before Dec 4 (the unknown-format path mapped only the time field). Now a
  known format, built from Alibaba's documented management-event structure:
  - `eventType` ConsoleSignin -> authentication (failure when errorCode or
    errorMessage is present); everything else -> API activity named
    `Service:EventName` (for example `Ram:CreateAccessKey`,
    `Oss:GetObject`, `Actiontrail:StopLogging`);
  - user from `userIdentity` (userName, else principalId, else accessKeyId,
    else the identity type such as `system`);
  - kept: `eventCategory` (management / data), `eventRW` (read / write),
    identity type, caller IP (service hostnames like `ecs.aliyuncs.com` and
    "Internal" are not addresses and are dropped), user agent.
  - Assumption, stated: the official data-events page returned no content
    when fetched, so data events (OSS object reads and writes) are assumed
    to share the management structure with `eventCategory: "Data"`. Moses's
    real logs will confirm or correct it.
- Detection (vendor-neutral, one regex per behaviour matching AWS and
  Alibaba service names): new access keys or login profiles (T1098.001),
  policy attachment and new policy versions (T1098.003), trail stop / delete
  / update and detector or recorder removal (T1685.002, ATT&CK v19 id), MFA
  device removal (T1556.006), each on its FIRST use by the identity; bulk
  object-storage reads (S3 / OSS GetObject over max(500, 5 x the identity's
  own 95th percentile) per day, T1530); console sign-in sprays and new
  sources through the authentication detectors.

### 3.4 Network flow / firewall / DNS

- Parsed: Zeek conn and DNS, NetFlow / Argus CSV (byte columns fixed for
  CTU-13), firewall syslog, CEF / LEEF, Cisco IOS, unknown formats via
  `infer.py`; the network pack has its own intake (Juniper, MikroTik syslog,
  counter CSV, probe JSON tested).
- Detection: beacons (periodicity), vertical and horizontal scans,
  internal fan-out, exfiltration volume, deny fan-out, novel counterparties,
  first-seen external sources; per-entity egress history in the endpoint
  engine.
- Honest state: no fair public benchmark with history exists (CTU-13
  captures are hours long, LANL flows have no clean baseline period). See
  08-RESULTS and 09-LIMITS.

### 3.5 Kubernetes audit logs

- Parsed: kube-apiserver `audit.k8s.io` Event lines: operation = `verb
  resource[/subresource]` (for example `get pods/exec`, `create
  serviceaccounts/token`), user, source IP, status code; 401 / 403 also
  become failed authentications; exec requests with a command become
  process events.
- Detection: first use by an identity of `get|list secrets`, `create
  clusterrolebindings`, `get|create pods/exec|attach` (modern API servers
  log websocket exec as GET: a real bug found on Dec 4 and fixed),
  `create serviceaccounts/token` (token minting; nodes and controllers do
  it all day, so only a first use counts); the identity's own history and
  the alert layer on top.
- What Metadata-level audit cannot show: pod specs (privileged, hostPath,
  hostNetwork). Advice: log `pods` at level Request.

## 4. What "agnostic" does NOT mean

It does not mean every technique fires on every source. A DNS log cannot
show a process tree; a CloudTrail log cannot show a reverse shell. The
promise is narrower and checkable: every source is normalised, the
detectors it can feed are switched on, the ones it cannot are listed with
the missing field, and nothing claims coverage it does not have.

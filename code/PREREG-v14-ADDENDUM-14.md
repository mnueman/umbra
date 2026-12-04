# Pre-registration v14, addendum 14 (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written after P-CRAWLBENCH trial 1 on the TEST seeds was
read (disclosed: the fixes below respond to it) and before any fix exists.
As addendum 13 required, every fix is developed on the DEV seed
(20261210) only and judged on the test seeds (20261211-13).

## What trial 1 showed (root causes found on the dev seed)

1. heritrix: 0 events. infer's container sniffer voted "syslog" for
   Heritrix crawl.log (ISO timestamp, then space separated columns); every
   line was parsed as a syslog header and no class was mapped.
2. csv: precision 0.0, recall 0.0. The column remote_ip was mapped as
   src_ip (right for a web SERVER log, wrong for a CLIENT fetch log whose
   URLs are absolute), and the worker column "fetcher" was not recognised,
   so every event's entity was the fetched site's address.
3. jsonl: precision 0.29 (recall 0.83). Polite crawling (one worker per
   host, fixed crawl delay) is periodic traffic to a host nobody else
   talks to: WEB_BEACON + NOVEL_COUNTERPARTY open a case.
4. Internal-network SSRF and container / cluster API SSRF: no detector.

## P-CRAWLFIX: the fixes (fixed here)

F1 (infer) Whitespace-column logs: when the syslog reading maps no role
   beyond time and at least 90% of lines split on runs of spaces into the
   same number (>= 8) of columns, the container is "columns" and roles are
   inferred per column by value type as for other headerless layouts; a
   low-cardinality token column (<= 256 distinct values, not a status,
   method or MIME type) becomes the host role when no other entity role
   is found.
F2 (infer lexicon) "fetcher", "worker", "crawler", "spider", "agent_id"
   name the host role.
F3 (infer) In a log whose url role holds absolute URLs (a client-side
   fetch log), a field named remote_ip / remote_addr / remoteip / server_ip
   is the destination (dst_ip), not the source.
F4 (WEB_BEACON only) A beacon re-fetches the same few resources: a
   (source, host, day) series qualifies only when distinct URL paths are
   at most 20% of its fetches (or at most 3). Polite crawling fetches
   distinct pages. NET_BEACON (flows, no URL) is unchanged.
F5 (new detector WEB_INTERNAL_FANOUT, family breadth, T1046 Discovery)
   An entity fetching, in one scored day, >= 8 distinct internal (RFC 1918,
   loopback, link-local) host:port destinations that it never fetched in
   the baseline days.
F6 (new rule WEB_CLUSTER_API, family rule, T1613 Discovery) HTTP fetches
   of container / cluster control APIs: Docker Engine API on ports
   2375 / 2376 or a /containers/json style path, kubernetes.default.svc,
   kubelet port 10250, /api/v1/secrets | /api/v1/pods on a cluster host.
F7 (WEB_IMDS) Canonicalise numeric host forms (decimal, hex, octal,
   IPv4-mapped IPv6) before matching the metadata address list (public
   SSRF filter-bypass knowledge).

## Criteria (test seeds, after all fixes)

1. Every layout parses: heritrix events > 0 on every test seed.
2. recall_case >= 0.80 on each layout (representable, non-evasive).
3. precision_case >= 0.50 on each layout.
4. false-benign 0; API valid and deterministic (as addendum 13).
5. No regression on the v12 agnostic evaluation (5 unknown-format sources,
   seed 20261205): per source, precision_case and recall_case each >= its
   value before the fixes. A fix that regresses a source is reverted and
   reported.
6. The full validation still runs and is deterministic (two runs, same
   hash). The hash may change (the Log-source agnostic category reads the
   v12 sources); the before/after scorecard is reported.

Predictions: the hex-IP variant (evasive in heritrix) is caught after F7;
the exponential 8-hour beacon and the 12 MB drip stay missed; the new RSS
feed twin (same URL every 15 minutes) stays a false-positive beacon case,
because it IS beacon-shaped; that one is left to context (an allow-list
or a change record), not tuned away.

Falsifier: any of 1 to 6 fails. Failures are reported with numbers;
nothing is tuned on the test seeds.

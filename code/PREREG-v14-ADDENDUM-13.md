# Pre-registration v14, addendum 13 (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written before the generator below exists and before any
measurement. Moses asked for a test on sample crawl fetch logs ("this is
very important") and chose realistic synthetic data (public and synthetic
data only; nothing from an employer).

## P-CRAWLBENCH: a realistic crawler fetch-log benchmark

A web crawler is an internet-facing fetcher that an attacker can steer
(server-side request forgery through submitted URLs) or take over. Its own
fetch log is often the only record. This benchmark measures Umbra's
log-source agnostic path (infer.scan -> approved mapping -> agnostic
detectors -> cases -> verdicts, and api.detect_events) on crawler fetch
logs, with NO detector change: every threshold stays frozen.

### Generator (umbra_val/crawl_bench.py), fixed here

Three real public log layouts, the same underlying crawl rendered in each:
1. heritrix: Heritrix 3 crawl.log (space separated, no header: timestamp,
   fetch status (negative codes for DNS failure, timeout, robots
   precluded), size, URI, discovery path, via, mime, worker thread,
   fetch-begin+duration, digest, source tag, annotations). It has NO
   request method, NO request size and NO resolved IP, so uploads and
   resolved-address evidence are not representable in it.
2. jsonl: a crawler service's own JSON lines (ts, worker, method, url,
   status, req_bytes, resp_bytes, dst_ip, duration_ms, ua).
3. csv: a fetch-status export with a header (time, fetcher, method, url,
   http_status, bytes_sent, bytes_received, remote_ip, mime).

Benign realism (the hard part, built in on purpose):
- 24 workers; a frontier of 20000 hosts with Zipf popularity; each host is
  assigned to ONE worker (host-affinity partitioning, as Heritrix, Nutch
  and StormCrawler do) and fetched at its own fixed crawl delay with small
  jitter: polite crawling is periodic traffic from one source to a host
  nobody else talks to, the exact shape of a beacon.
- New hosts discovered every day; robots.txt before each host's first
  fetch of the day; status mix (200, redirects, 404, 403, 429, 5xx, DNS
  failures and timeouts); log-normal response sizes and occasional large
  binaries (PDF, video).
- Twins: results upload to the crawler's own ingest API every 4 hours from
  every worker; one worker polls a few RSS feeds every 15 minutes; every
  worker health-checks an internal service (10.0.0.5:8080/health) every
  minute; public pages whose PATH contains "meta-data" or "metadata".
- 14 days: days 0-9 baseline, days 10-13 scored.

Attacks on the scored days (each a labelled (worker, day, sub, variant,
evasive) instance; at least 2 instances per variant per seed):
- T1552.005 cloud metadata via SSRF: AWS IMDSv1 credentials path, GCE
  metadata host, Azure identity token path, a redirect from an external
  URL to the metadata address (both fetches logged), a decimal-IP host
  (2852039166) where the log records the resolved IP, and (evasive) a
  hex-IP host (0xa9fea9fe) in the heritrix layout, which records no IP.
- T1046 internal service discovery via SSRF: one worker fetches 15 to 40
  internal addresses and ports (RFC 1918, admin ports) in minutes.
- T1613 container / cluster API via SSRF: http://127.0.0.1:2375/containers/json,
  https://kubernetes.default.svc/api/v1/secrets.
- T1567.002 / T1567.003 / T1567 exfiltration: PUT of 200-400 MB to a cloud
  bucket, 5 x 2 MB POSTs to a paste site, 60 MB POST to a rare host, and
  (evasive) 12 MB in 30 drips to a rare host (under the frozen bar).
- T1071.001 beacon from a taken-over worker: 120 s with 10% jitter to a
  rare host, the same URL every time; (evasive) exponential sleeps during
  8 hours only.

### Seeds

dev 20261210 (any FUTURE detector work may look at it), test 20261211,
20261212, 20261213 (measured now and re-measured only under a new
pre-registration).

### Metrics (per layout and seed; no target values except where stated)

recall_detector and recall_case over non-evasive instances that the
layout can represent (instances it cannot represent are counted
separately as "not_representable"), evasive caught, precision_case,
cases per day, rule fires off-label (twins), the verdict by truth table,
and per-sub recall. Through api.detect_events: every case valid
(validate_case), auto-clear disabled, and two runs with the same input
give the same output hash.

Stated targets (criteria): false-benign 0 (no labelled attack gets a
benign_explained verdict); determinism (identical output hash, two runs).

Predictions, written down before measuring (to be compared, not tuned
toward): metadata SSRF variants with a visible host or IP are caught
(WEB_IMDS rule); internal-network SSRF (T1046 via HTTP) and the
container-API variants are MISSED (no agnostic detector reads private
destinations in HTTP fetches); polite crawling produces false-positive
beacon cases, so precision_case will be lower than on the v12 crawler
source (0.75).

Whatever the result, it is reported in INTEGRATION.md and HANDOFF-NOTES.
A detector change in response is a NEW pre-registration that may be
developed on the dev seed only and is judged on the test seeds.

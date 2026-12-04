# Pre-registration PLATFORM-P5 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before any of the code below exists.

## P-RELAGN: the reliability (SRE) pack becomes log-source agnostic

Moses (Dec 4): "The other groups need to be agnostic as well." Today the
reliability pack only accepts pre-summarised rows (one per service per
day with fixed field names). The security group accepts any log through
umbra_core.infer.

Change:
1. umbra_platform/packs/reliability/intake.py: raw lines in ANY container
   infer can sniff (JSON, CSV/TSV, key=value, syslog key=value) ->
   per-service daily rollups. Field roles are inferred from an SRE
   vocabulary (service, time, status, level, latency, request and error
   counts, p99, memory, memory limit, disk free and size, certificate
   expiry, event reason) using infer's container sniffing, record parsing
   and value typing. infer's security vocabulary and outputs are NOT
   changed. The approval-hash discipline of infer applies: a proposed
   mapping is applied only with its hash.
   Record kinds: request records (count 1, error if status >= 500 or level
   error/fatal, latency sample), aggregate records (request and error
   counts summed, p99 = max of reported p99s), gauge records (memory max,
   disk free min, certificate days-left min) and event records (OOM kill,
   crash/back-off, restart, deploy/rollout words).
2. Missing-field tolerance (pack v0.2.0): a measurement a source does not
   carry is ABSENT, never zero; detectors whose inputs are absent do not
   run. Found while reading the code, before measuring: with absent
   certificate or disk data, R_CERT and R_DISK_FORECAST read 0 and would
   fire on every service. SLO targets come from configuration (default
   0.999), not from logs.

Bench (platform_bench/reliability_render.py): the reliability world's rows
rendered as raw logs in four layouts (json, csv, kv, syslog_kv): hourly
service traffic summaries (requests and errors split exactly over 24 hours,
the day's p99 reported in one hour and lower values in the rest), gauge
samples, and orchestrator event lines. Plus a request-level unit test on a
small access log (counts, nearest-rank p99).

Criteria:
1. Parity: for every layout, on the read seeds 20261233-35 and the fresh
   seeds 20261248, 20261249, 20261250, the intake's rollups equal the
   source rows for every field the pack reads, and the pack's cases and
   watchlist are identical to the direct-rows run.
2. No mapping by hand: the proposed mapping is used as is (approval =
   its hash) on every layout.
3. Missing fields: the same seeds rendered WITHOUT gauge and event lines
   (traffic only) run without error, R_CERT, R_DISK_* , R_MEM_LEAK, R_OOM,
   R_RESTARTS never fire, and every case raised is also raised (same
   service and day) in the full run.
4. v0.2.0 on full rows is byte-identical to v0.1.5 (cases, watchlist,
   findings) on all six seeds.
5. Full platform test suite passes; determinism over two runs.
Falsifier: any criterion fails; reported with numbers.

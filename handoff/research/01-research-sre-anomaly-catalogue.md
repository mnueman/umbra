# Subagent: Research SRE anomaly catalogue

Source: agent-a182d2d81959650c4.jsonl

## Task given to the subagent (verbatim)

Research task (web research; write NO code and change NO files). Output a structured markdown report, under about 2500 words, with a source URL for every claim.

Context: I'm designing a "reliability anomaly pack" for an anomaly-detection platform. The platform today detects SECURITY anomalies deterministically: per-entity baselines, calibrated percentiles, corroboration from 2+ independent detector families before anything becomes a case, a fixed daily case budget, and code-only scoring (an LLM may only explain or triage). An SRE team wants reliability anomalies: things that predict incidents or reveal near-misses that did not cause an outage this time.

I need:
1. A catalogue of 15-25 reliability anomaly types SRE teams actually care about. Examples to consider (verify and extend): SLO error-budget burn (multi-window multi-burn-rate alerts, Google SRE Workbook), latency creep / tail-latency drift, saturation trends (USE method: utilization, saturation, errors; Brendan Gregg), RED method signals (rate, errors, duration), memory leaks (monotonic growth), disk-fill forecasting, retry storms, thundering herd, cascading failure precursors, dependency latency, certificate expiry, queue backlog growth, GC pauses, deploy-correlated regressions (change-aware anomaly detection), noisy-neighbour, clock skew, DNS resolution failures, connection-pool exhaustion, crash loops, flapping health checks, capacity headroom, cost anomalies.
   For EACH: what it is; the telemetry it needs (metrics, logs, traces, events, deploy records; and the time resolution, e.g. 1-minute series vs daily); the standard detection approach (static threshold, burn rate, seasonal baseline such as STL / Holt-Winters, change-point detection, trend / forecast, correlation with a deploy); the typical false-positive sources; and whether it can be detected from per-entity DAILY aggregates or truly needs minute-level time series.
2. Published practitioner guidance on alert quality for SRE: avoiding alert fatigue, symptom vs cause alerting, burn-rate math (exact window / threshold pairs from the Google SRE Workbook chapter "Alerting on SLOs"), and what "precision" and "recall" mean for SRE alerting.
3. How SRE anomaly detection is evaluated or benchmarked publicly: datasets (for example NAB (Numenta Anomaly Benchmark), Yahoo S5, the KPI anomaly detection datasets from AIOps challenges, LogHub for log anomalies, TrainTicket / microservice fault-injection datasets), with license notes and whether each is labelled.
4. Change correlation: how deploy / config change events are used to attribute regressions (for example canary analysis, Kayenta-style statistical comparison).

Be precise; distinguish sourced facts from your own inference. If a source is paywalled or unreachable, say so rather than guessing.

## Final report (verbatim)

# Reliability Anomaly Pack: research report

**How to read this:** a statement followed by a URL comes from that source; I fetched each source this session unless the note says otherwise. Statements marked **[Inference]** are my own judgement, not from a source. The column on whether daily aggregates are enough is my inference in every row, unless a source is cited.

**Unreachable or partly read sources:**
- Yahoo Webscope (webscope.sandbox.yahoo.com) did not resolve (DNS failure).
- The Netflix Kayenta blog returned HTTP 403.
- Rob Ewaschuk's "My Philosophy on Alerting" Google Doc came back with no body text.
- For FUNNEL, Metastable Failures and RCAEval I read search-result abstracts only, not the full text.

---

## 1. Catalogue of reliability anomaly types (22)

**Frameworks behind the catalogue:**
- **Four golden signals** (latency, traffic, errors, saturation). The source says to track successful and failed latency separately, and notes that "many systems slow down well before reaching 100% utilization". https://sre.google/sre-book/monitoring-distributed-systems/
- **USE method** (Brendan Gregg):
  - Utilization is "the average time that the resource was busy servicing work".
  - Saturation is "the degree to which the resource has extra work which it can't service, often queued".
  - Errors is "the count of error events".
  - Key warning: "a total utilization of, say, 70% can hide short bursts of 100% utilization". In one customer case, 5-minute averages showed CPU capped near 80% while it actually hit 100% for seconds at a time.
  - https://www.brendangregg.com/usemethod.html
- **RED method** (Tom Wilkie, 2015): Rate, Errors, Duration for each service. RED reflects user experience and USE reflects machine health; Wilkie calls them "two different views on the same system". https://grafana.com/blog/2018/08/02/the-red-method-how-to-instrument-your-services/

**Column key:**
- **Telemetry / resolution:** the data the detector needs and how finely it must be sampled.
- **Standard detection:** the usual way practitioners detect it.
- **Typical FPs:** common false-positive sources.
- **Daily OK?:** whether per-entity daily aggregates are enough. **Y** = yes, **N** = needs minute-level series, **P** = partial: a daily rollup can carry a minute-derived feature.

| # | Anomaly | Telemetry / resolution | Standard detection | Typical FPs | Daily OK? |
|---|---|---|---|---|---|
| 1 | **SLO error-budget burn (fast)** | Good/total event counts (SLI). Windows of 5m/1h and 30m/6h | Multiwindow, multi-burn-rate (§2). https://sre.google/workbook/alerting-on-slos/ | Low traffic: at 10 req/h, one failure is a 1,000x burn rate for a 99.9% SLO (same source) | **N** |
| 2 | **SLO budget burn (slow)** | Same SLI counts. Windows of 6h/3d | Burn rate 1, 3d long window, 6h short window, sent as a ticket (same source) | Partial-day outages; SLO set wrongly | **Y** (3-day window fits a daily cadence) [Inference] |
| 3 | **Latency creep / tail drift** | Latency histograms (p50/p99/p99.9) per service | Golden signal: latency. Look at the distribution, because averages hide bimodal latency. https://sre.google/sre-book/addressing-cascading-failures/. Seasonal baseline (S-H-ESD: decomposition plus robust ESD, GPL-3.0, archived 2021) https://github.com/twitter/AnomalyDetection | Traffic-mix shifts, weekly seasonality, client changes | **P**: a daily p99 trend catches slow creep; spikes need minutes [Inference] |
| 4 | **Error-rate change (RED errors)** | Request and error counters | Ratio threshold or burn rate. Alert "as high up in the stack as possible". https://prometheus.io/docs/practices/alerting/ | Implicit errors (wrong content with a 200 status) are missed (https://sre.google/sre-book/monitoring-distributed-systems/); bot traffic | **P** |
| 5 | **Saturation trend (CPU, threads, FDs)** | USE metrics; seconds-level needed for bursts (https://www.brendangregg.com/usemethod.html) | Threshold on utilization plus queue length. Thread or file-descriptor exhaustion makes health checks fail. https://sre.google/sre-book/addressing-cascading-failures/ | Batch jobs; autoscaler warm-up | **P**: daily peak/p95 trend works; bursts need sub-minute data |
| 6 | **Capacity headroom shrinking** | Peak utilization against capacity; HPA at max replicas (`kube_horizontalpodautoscaler_status_desired_replicas >= ...spec_max_replicas`) https://samber.github.io/awesome-prometheus-alerts/rules/orchestrators/kubernetes/ | Trend or forecast. Capacity "often require[s] human intervention to avoid an outage in the near future". https://prometheus.io/docs/practices/alerting/ | Planned launches, seasonal peaks | **Y** [Inference] |
| 7 | **Memory leak (monotonic growth)** | Resident memory per process or container; OOM-kill events | Bucketing plus pivot detection, then heap snapshots. Azure RESIN reports 85% precision and 91% recall, and a 41x cut in low-memory VM reboots. https://www.usenix.org/conference/osdi22/presentation/lou-resin | Caches warming up; JVM heap sizing | **Y** for slow leaks (monotonic daily max) [Inference] |
| 8 | **OOM kills** | `increase(node_vmstat_oom_kill[30m]) > 0`; container `OOMKilled` reason https://samber.github.io/awesome-prometheus-alerts/rules/basic-resource-monitoring/host-and-hardware/ | Count > 0 (static) | Deliberately tight limits | **Y** (daily count) |
| 9 | **Disk-fill forecast** | Free bytes per filesystem | `predict_linear(node_filesystem_avail_bytes{...}[3h], 86400) <= 0`, `for: 2m` (same awesome-prometheus-alerts host page). predict_linear "predicts the value of time series t seconds from now". https://prometheus.io/docs/prometheus/latest/querying/functions/ | Log rotation sawtooth; temp files | **Y** for multi-day forecasts; the 3h-window version is minute-level |
| 10 | **Queue backlog / consumer lag growth** | Queue depth, consumer lag | Trend threshold. "Queued requests consume memory and increase latency." https://sre.google/sre-book/addressing-cascading-failures/ | Batch producers; consumer redeploys | **P** |
| 11 | **Retry storm / retry amplification** | Retry counters per client and layer; request fan-out (traces) | Retry-rate threshold. Retries multiply across layers: 3 layers × 4 attempts = 64x (https://sre.google/sre-book/addressing-cascading-failures/); 5 layers × 3 retries = 243x (https://builder.aws.com/content/3EumjoZascWd1oZiEgL8ORlv3qE/timeouts-retries-and-backoff-with-jitter). Retry storms are the classic sustaining loop in metastable failures (Bronson et al., HotOS 2021, abstract only) https://brooker.co.za/blog/2021/05/24/metastable/ | Retries are a symptom of something else (cascading-failures chapter) | **N** |
| 12 | **Thundering herd / synchronized load** | Request rate at sub-minute resolution; cron/timer schedules | Spike detection. Jitter avoids synchronized retries and periodic jobs. https://builder.aws.com/content/3EumjoZascWd1oZiEgL8ORlv3qE/timeouts-retries-and-backoff-with-jitter | Legitimate top-of-hour traffic | **N** |
| 13 | **Cascading-failure precursors** | In-flight requests, queue length, GC activity, cache hit rate, health-check failures, task restarts; also "monitor and alert when too many servers enter these [degraded] modes". https://sre.google/sre-book/addressing-cascading-failures/ | Multi-signal (corroborating) thresholds | Overload during legitimate peaks | **N** |
| 14 | **GC pause / GC death spiral** | GC time and pause histograms | Threshold on GC time fraction. Less CPU → more RAM → more GC is the "GC death spiral". https://sre.google/sre-book/addressing-cascading-failures/ | Heap resizing; full GC on deploy | **P** |
| 15 | **Dependency latency / timeout rate** | Client-side latency per downstream (traces) | Percentile baseline. Set timeouts at the downstream p99.9 for a 0.1% false-timeout rate. https://builder.aws.com/content/3EumjoZascWd1oZiEgL8ORlv3qE/timeouts-retries-and-backoff-with-jitter | Internet clients with high latency (same source) | **P** |
| 16 | **Connection-pool exhaustion** | Pool active/idle/wait counts | Saturation threshold [Inference; no dedicated source found]. The cascading-failures chapter covers the related thread and file-descriptor exhaustion | Pool sized for peaks | **N** |
| 17 | **Crash loops** | `max_over_time(kube_pod_container_status_waiting_reason{reason="CrashLoopBackOff"}[5m]) >= 1`, `for: 2m` https://samber.github.io/awesome-prometheus-alerts/rules/orchestrators/kubernetes/ | Static count; restart deltas | Init jobs; expected restarts | **Y** (daily restart count) |
| 18 | **Flapping health checks** | Check-state history | Nagios: percent state change over the last 21 checks, with high and low hysteresis thresholds https://assets.nagios.com/downloads/nagioscore/docs/nagioscore/4/en/flapping.html. Health-check kills under overload can make things worse https://sre.google/sre-book/addressing-cascading-failures/ | Thresholds set too low (Nagios docs) | **P** (daily flap count) |
| 19 | **Certificate expiry** | Cert not-after date | `ssl_verified_cert_not_after{chain_no="0"} - time() < 86400 * 7` (warning) https://samber.github.io/awesome-prometheus-alerts/rules/network-and-security/ssl-tls/ | Certs already renewed but not yet deployed; internal test certs | **Y** |
| 20 | **Clock skew / NTP unsynchronized** | `node_timex_offset_seconds` > 0.05 s and still drifting, `for: 10m`; sync_status==0 https://samber.github.io/awesome-prometheus-alerts/rules/basic-resource-monitoring/host-and-hardware/ | Static threshold | VM migration; leap seconds [Inference] | **P** (daily max offset) |
| 21 | **Noisy neighbour** | Per-task cycles-per-instruction (hardware counters) | Google CPI²: learn normal CPI, flag outliers, identify the antagonist, throttle it (EuroSys 2013) https://research.google/pubs/cpi2-cpu-performance-isolation-for-shared-compute-clusters/ | Workload phase changes | **N** |
| 22 | **Deploy-correlated regression** | Metrics plus deploy/config event records (1-min KPIs in FUNNEL) | Change-point detection plus correlation with the change (§4) | Concurrent changes; diurnal shifts | **P**: attribution needs minute data around the change; daily "post-deploy delta" is possible |
| 23 | **Cost anomaly** | Billing data (daily) | AWS Cost Anomaly Detection: ML with weekly and monthly seasonality; runs about 3 times a day; up to 24h delay; needs 10 days of history for a new service https://docs.aws.amazon.com/cost-management/latest/userguide/manage-ad.html | Planned scale-ups, reserved-instance purchases | **Y** |
| 24 | **Network error ratio / conntrack** | Receive/transmit errors over packets > 1%; conntrack entries/limit > 0.8 https://samber.github.io/awesome-prometheus-alerts/rules/basic-resource-monitoring/host-and-hardware/ | Static ratio | NIC resets | **P** |

**DNS resolution failures:** awesome-prometheus-alerts has a CoreDNS rule set (https://samber.github.io/awesome-prometheus-alerts/rules/network-and-security/coredns/), but I did not fetch the expressions. This catalogue has no sourced DNS-specific detector.

**License note:** the awesome-prometheus-alerts rules are CC BY 4.0 (attribution required); the site code is MIT (https://samber.github.io/awesome-prometheus-alerts/rules/orchestrators/kubernetes/).

**Fit with your platform [Inference]:**
- **Daily aggregates work for:** rows 2, 6, 7, 8, 9, 17, 19 and 23, which are slow-moving or count-based. These suit per-entity daily baselines with calibrated percentiles.
- **Minute-level series are needed for:** rows 1, 11, 12, 13, 16 and 21, which are fast-dynamics.
- **For the partial rows:** a pragmatic design computes minute-level features upstream (daily max burn rate, daily p99, flap count, maximum clock offset) and feeds them into the daily per-entity pipeline. That catches near-misses after the fact but cannot page in real time.
- **Corroboration pairs that map well onto your "2+ independent detector families" rule:**
  - saturation (USE) + latency (RED)
  - retries + dependency latency
  - deploy event + error-rate change

---

## 2. Alert-quality guidance

**Symptom vs cause** (Google SRE book: https://sre.google/sre-book/monitoring-distributed-systems/)
- Monitoring answers "what's broken, and why". The "what" is the symptom and the "why" is the cause.
- "'What' versus 'why' is one of the most important distinctions in writing good monitoring."
- Black-box monitoring is symptom-oriented. White-box monitoring can reveal imminent problems and failures hidden by retries.

**Paging rules** (same source)
- "Every page should be actionable."
- "Every page response should require intelligence."
- Pages should concern a novel problem.

**Alert fatigue** (same source)
- "When pages occur too frequently, employees second-guess, skim, or even ignore incoming alerts."
- Don't alert just because "something seems a bit weird".
- Email alerts "tend to easily become overrun with noise".
- Rote responses should be automated.

**Prometheus guidance** (https://prometheus.io/docs/practices/alerting/)
- "keep alerting simple, alert on symptoms."
- Alert on capacity before it becomes urgent.
- Monitor the monitoring system itself (metamonitoring).
- For batch jobs, allow at least two full runs before paging.

**Precision and recall for SRE** (SRE Workbook, https://sre.google/workbook/alerting-on-slos/)
- **Precision:** the share of detected events that were significant.
- **Recall:** the share of significant events that were detected.
- **Detection time:** how long notification takes.
- **Reset time:** how long alerts keep firing after the issue is resolved.
- "Significant" is defined in budget terms: an event that uses up a meaningful fraction of the error budget.

**Burn-rate math** (same source)
- Burn rate is "how fast, relative to the SLO, the service consumes the error budget". A burn rate of 1 uses exactly the whole budget by the end of the SLO window.
- Budget consumed when an alert fires = burn rate × alert window ÷ SLO period. Check: 14.4 × 1h ÷ 720h = 2%.
- The page walks through six iterations:
  1. Error rate ≥ SLO over about 10 minutes: low precision.
  2. A longer window, e.g. 36h: poor reset time.
  3. A `for:` duration: advised against.
  4. A single burn rate of 36 over a 1h window: reset time of 58 minutes.
  5. Multiple burn rates.
  6. **Multiwindow, multi-burn-rate** (recommended).
- **Short window:** "make the short window 1/12 the duration of the long window".

**Recommended parameters for a 99.9% SLO (Table 5-8):**

| Severity | Long window | Short window | Burn rate | Budget consumed |
|---|---|---|---|---|
| Page | 1h | 5m | 14.4 | 2% |
| Page | 6h | 30m | 6 | 5% |
| Ticket | 3d | 6h | 1 | 10% |

**Edge cases** (same source)
- **Low-traffic services:** options are synthetic traffic, combining services, client retries with backoff, or a lower SLO / longer window.
- **90% target:** a full outage uses only about 1.4% of the budget per hour, so the 2% page can never fire.
- **99.999% target:** a monthly budget is gone in about 26 seconds.

**Mapping to your platform [Inference]:** the burn-rate pair is effectively a corroboration rule (both windows must agree), and the 2%/5%/10% budget fractions give a principled severity scale. Your fixed daily case budget plays the same role for human attention that the error budget plays for user impact.

---

## 3. Public evaluation datasets

| Dataset | Content | Labelled? | License / terms | Source |
|---|---|---|---|---|
| **NAB** | 58 streaming series: AWS server metrics, Twitter volume, ad clicks, traffic, plus artificial series | Yes; anomaly windows in `combined_windows.json` | MIT | https://github.com/numenta/NAB |
| **Yahoo S5** | 367 series: A1 real Yahoo traffic; A2–A4 synthetic (A4 adds change points). Sources disagree on the A1 count (65 vs 67) | Yes | **Unverified**; Webscope site unreachable. Historically click-through research terms [Inference: confirm before any commercial use] | https://rdrr.io/cran/harbinger/man/A1Benchmark.html |
| **AIOps 2018 KPI** | Minute-level KPIs from internet companies (one survey cites 29 KPIs, 5.9M points, 2.26% anomalies); evaluated with delay-tolerant F1, often k=7 | Yes ("all anomalies annotated") | Repository is MIT | https://github.com/NetManAIOps/KPI-Anomaly-Detection ; https://arxiv.org/abs/2208.03938 |
| **SMD (Server Machine Dataset)** | 28 machines, 38 dimensions, 5 weeks | Yes, plus labels for which dimensions explain each anomaly | Repository is MIT; no SMD-specific license stated | https://github.com/NetManAIOps/OmniAnomaly |
| **LogHub** | HDFS, BGL, Thunderbird, OpenStack, Hadoop and others | Labelled ones marked: HDFS_v1/v3, Hadoop, OpenStack, BGL, Thunderbird | "freely available for research or academic work"; other uses need the repository's LICENSE | https://github.com/logpai/loghub |
| **TrainTicket** | 41-microservice benchmark system (a system, not a dataset) | n/a | Apache-2.0 | https://github.com/FudanSELab/train-ticket |
| **RCAEval** | 735 failure cases, 11 fault types, on Online Boutique, Sock Shop and TrainTicket | Root-cause service and indicator annotated | License not confirmed | https://arxiv.org/abs/2412.17015 |

**Critique of these benchmarks:** Wu & Keogh (TKDE 2021) argue that most exemplars in the Yahoo, NAB and NASA sets suffer from:
- triviality (solvable with one line of code),
- unrealistic anomaly density,
- mislabeled ground truth,
- run-to-failure bias.

They propose the UCR Anomaly Archive instead. https://arxiv.org/abs/2009.13807

**Practical consequence [Inference]:** public benchmarks are point/window anomaly sets, not incident-labelled operational data. Production evaluation of SRE detectors (Gandalf, RESIN, FUNNEL below) uses internal incident or ticket ground truth. For the pack, a replay against your own postmortem and incident records, measured as Workbook-style precision/recall/detection time, is the more meaningful evaluation. NAB-style windowed scoring is a reasonable public sanity check.

---

## 4. Change correlation

**Google SRE Workbook, canarying** (https://sre.google/workbook/canarying-releases/)
- Prefer a simultaneous control population over before/after comparison. The source says "it is difficult to assess degradation of performance with before/after evaluation", because "the degradation may very well have happened in the control system too".
- Pick "perhaps no more than a dozen" metrics that are "clearly attributable to the change", tied to users, and isolated. Prefer error rate and latency over CPU and memory.
- Run one canary at a time.
- Metric intervals must be ≤ the canary duration.
- Performance defects often show only under heavy load.

**Kayenta (Google and Netflix)** (https://cloud.google.com/blog/products/gcp/introducing-kayenta-an-open-automated-canary-analysis-tool-from-google-and-netflix)
- About 1% of traffic goes to the canary, with a **freshly deployed baseline** on production code ("typically three instances" each). This minimizes startup effects.
- The result is a weighted 0–100 score classified as success, marginal or failure. Marginal goes to human approval; failure triggers rollback.

**NetflixACAJudge** (https://spinnaker.io/docs/guides/user/canary/judge/)
- Uses a Mann-Whitney U test with a 98% confidence interval that must fall outside ±0.25×|Hodges-Lehmann estimate|. An effect-size gate follows (`meanRatio` or `cles`).
- Each metric is classified Pass, High, Low or Nodata.
- Group score = Pass ÷ total × 100. Groups are combined by weighted average.
- A `critical` metric failure forces a score of 0. If 50% or more of metrics are Nodata, the score is also 0.

**Research systems**
- **Microsoft Gandalf** (NSDI '20): correlates fault signals with every ongoing rollout in space and time, ranks candidate rollouts with an ensemble, and uses a binary impact classifier to make a go/no-go decision. Reported precision is 92.4% with 100% recall (data plane) and 94.87% precision with 99.84% recall (control plane). https://www.usenix.org/conference/nsdi20/presentation/li
- **FUNNEL** (IEEE TSC 2018, Tsinghua): uses singular spectrum transform for change detection and difference-in-differences to separate causal impact from coincidence, on 1-minute KPIs. Reported accuracy is above 99.7% on historical data. Abstract only read. https://dblp.uni-trier.de/rec/journals/tsc/ZhangLPCQTZJF18.html
- **SCWarn** (ESEC/FSE 2021): at a large bank, 50.4% of incidents were traced to bad changes. Uses multimodal metric and log anomaly detection, with F1 of 0.95. https://2021.esec-fse.org/details/fse-2021-papers/97/Identifying-Bad-Software-Changes-via-Multimodal-Anomaly-Detection-for-Online-Service-

**Design implications [Inference]:**
- Difference-in-differences (changed entities against unchanged peers over the same window) is the deterministic, code-only analogue of Kayenta's simultaneous baseline. It fits your per-entity baselines.
- A deploy event works naturally as one "detector family" in the 2+-family corroboration rule.
- Keep the fixed thresholds and Nodata handling explicit, as the Kayenta judge does.

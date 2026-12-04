import pathlib


def sub(path, old, new):
    p = pathlib.Path(path)
    t = p.read_text(encoding="utf-8")
    assert t.count(old) == 1, (path, old[:70], t.count(old))
    p.write_text(t.replace(old, new), encoding="utf-8", newline="\n")


SEC5F = """## 5f. Crawler fetch logs (P-CRAWLBENCH / P-CRAWLFIX)

A crawler is an internet-facing fetcher an attacker can steer (server-side
request forgery through submitted URLs) or take over; its own fetch log is
often the only record. `umbra_val/crawl_bench.py` is a realistic synthetic
benchmark: one crawl per seed (24 workers, 20000 sites, about 250000
fetches, 14 days) rendered in three real layouts (Heritrix 3 crawl.log,
a crawler service's JSON lines, a CSV fetch export). Hard benign built
in: one worker per site at a fixed crawl delay (periodic traffic to a host
nobody else talks to: beacon shaped), thousands of new sites a day,
internal health checks, results uploads, RSS polling. Attacks: metadata
SSRF in six forms (incl. decimal and hex IP hosts, redirect), internal
port sweep via SSRF, Docker / Kubernetes API via SSRF, four exfiltration
variants, two beacons; evasive variants are labelled as such.

Trial 1 (frozen v14.1, three held-out test seeds, identical on each):
Heritrix 0 events (the sniffer read crawl.log as syslog), CSV precision
0.0 and recall 0.0 (remote_ip taken as the source, the worker column not
recognised), JSON precision 0.29 (polite crawling as beacons) and no
detector for internal SSRF. Seven fixes (PREREG-v14-ADDENDUM-14),
developed on the dev seed only, judged once on the test seeds:

| Layout | Cases per seed | precision_case | recall_case (non-evasive) | false-benign |
|---|---|---|---|---|
| Heritrix crawl.log | 21 | 0.905 | 1.0 | 0 |
| JSON lines | 28 to 29 | 0.929 to 0.931 | 1.0 | 0 |
| CSV export | 28 to 29 | 0.929 to 0.931 | 1.0 | 0 |

Fixes: whitespace-column logs mistaken for syslog are re-read as columns
with the worker / thread as the entity; fetcher / spider / agentid name the
host; remote_ip in a client-side fetch log (absolute URLs) is the
destination; WEB_BEACON needs repeated resources (at most 3 distinct paths
or 20% of fetches); new WEB_INTERNAL_FANOUT (8+ new internal host:port
destinations in a day, T1046) and WEB_CLUSTER_API (Docker Engine API,
in-cluster Kubernetes API, kubelet; T1613); WEB_IMDS canonicalises
decimal / hex / octal / IPv4-mapped hosts. The five v12 unknown-format
sources give identical numbers before and after.

Left, as predicted: the 2 false positives per seed are a newly added RSS
feed polled every 15 minutes (it IS beacon shaped; suppress with an
allow-list or a change record, not a threshold); the exponential-sleep
8-hour beacon and a 12 MB drip are missed; uploads are not visible in
Heritrix logs at all (the format has no method or request size).
Records: code/tools/crawl_bench_trial1_result.json (before),
code/tools/crawl_bench_result.json (after).

"""
sub("INTEGRATION.md", "## 6. Configuration\n", SEC5F + "## 6. Configuration\n")
sub("docs/STATE.md",
    "   attack is benign_explained, 43 API cases all valid.\n",
    "   attack is benign_explained, 43 API cases all valid.\n"
    "12. Crawler fetch logs (realistic synthetic benchmark, three real layouts):\n"
    "   before fixes Heritrix produced 0 events and CSV precision / recall were\n"
    "   0.0; after seven pre-registered fixes, on three held-out seeds,\n"
    "   precision 0.905 to 0.931 and recall 1.0 on every layout, false-benign 0,\n"
    "   no regression on the earlier sources (INTEGRATION.md 5f).\n")
p = pathlib.Path("HANDOFF-NOTES.md")
t = p.read_text(encoding="utf-8")
t += """
## v14.2: crawler fetch logs (P-CRAWLBENCH ADDENDUM-13 sha256 f9ef3ff5..., P-CRAWLFIX ADDENDUM-14 sha256 72feb1e1...)

Moses asked for a test on crawl fetch logs ("very important") and chose
realistic synthetic data. umbra_val/crawl_bench.py: one crawl per seed in
three real layouts; seeds dev 20261210, test 20261211-13.

Trial 1 (frozen code, test seeds; tools/crawl_bench_trial1_result.json):
heritrix 0 cases (0 events: infer read crawl.log as syslog); csv 558-598
cases at precision 0.0, recall 0.0 (remote_ip mapped as src_ip, "fetcher"
not a host key: every event's entity was the fetched site); jsonl 96 cases,
precision 0.292, recall 0.833 (polite crawling = beacon + novelty; internal
SSRF and cluster-API SSRF undetected). False-benign 0, API valid and
deterministic.

P-CRAWLFIX (written after reading trial 1, disclosed; fixes developed on
the dev seed only): F1 column re-read of syslog-looking logs + low-
cardinality token column as host; F2 fetcher / spider / agentid; F3
remote_ip is the destination in a client-side fetch log; F4 WEB_BEACON path
diversity; F5 WEB_INTERNAL_FANOUT; F6 WEB_CLUSTER_API (a first draft
matched a public /containers/json-guide page; restricted to loopback /
internal hosts before any test-seed run); F7 canonical_host for WEB_IMDS.
Test seeds (tools/crawl_bench_result.json): heritrix 21 cases p0.905 r1.0;
jsonl / csv 28-29 cases p0.929-0.931 r1.0; false-benign 0; API valid and
deterministic; v12 agnostic sources identical before / after. All five
criteria pass; criterion 6 (validation deterministic) is the release runs.
Predictions held: the new-RSS-feed twin stays a false positive (2 per
seed), the exponential beacon and the 12 MB drip stay missed, the hex-IP
host is caught after F7. Tests: tests/test_v14_crawlfix.py (23).
"""
p.write_text(t, encoding="utf-8", newline="\n")
print("ok")

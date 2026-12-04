# Running Umbra on your own logs

No em dashes. For Moses (and the integrating agent) on the work machine.
Your real logs never come back into this repository.

## 0. Install (once)

```
cd code
python3 -m venv .venv
.venv/bin/pip install numpy scikit-learn pytest fpdf2 pypdf reportlab mcp
.venv/bin/python -m pytest tests/ -q          # should be green before you start
```

## 1. Give it history first

Anomaly detection compares each account, host, service or device with its
OWN past. Umbra trains on the first 30 days of what you give it and scores
the days after. Give it at least 30 days before the days you want judged
(60 days total is the tested shape). Day 0 is `--base-date`, a Monday.
With less history, rules still fire but quiet-attack detection is weak
(measured on public data: docs/STATE.md).

## 2. Security logs (any source)

```
# what can this source support? (detectors on/off and why)
python -m umbra_platform onboard --source raw.log --name mysource --out report.json
```
- Known formats (Windows JSON/XML, Sysmon, Linux auth, auditd, CloudTrail,
  Okta, k8s audit, Zeek, CEF/LEEF, and others): go straight to normalise.
- Unknown format: open `report.json`, check `proposed_mapping` (which column
  is the user, source IP, time ...), save it as `mapping.json` unchanged
  if it is right. Its `sha256` is your approval: an edited mapping is
  refused, so re-run onboard after fixing the source instead.
- Dates like 02/11/2026: the day/month order is read from the data (a value
  over 12, else the order that keeps consecutive lines close in time). If
  the sample cannot decide, `needs_review` says so: re-run onboard with
  `--date-order dmy` (or `mdy`).
- Optional LLM review and explanations of every alert: see INTEGRATION.md
  section 4.5 (your Claude credentials, on your machine).

```
python -m umbra_platform normalise --source raw.log --out events.jsonl [--mapping mapping.json]
python -m umbra_platform run --pack security --events events.jsonl --base-date 2026-10-05 \
       --registries registries.json --out result.json
```

`registries.json` (optional, raises precision a lot): your context.
```
{"change_tickets": [["host01", 41]], "approved_tools": ["psexec.exe"],
 "intel_dests": ["203.0.113.9"]}
```
(day numbers count from the base date).

For very large volumes use the library: `umbra_core.assemble.EndpointAssembler`
takes one day of events at a time (bounded memory) and gives exactly the
records a single call would; pass them to `umbra_core.api.detect_records`.

## 3. The other groups

```
# SRE: metrics and orchestrator events in any format
python -m umbra_platform run --pack reliability --metrics rollups.jsonl --base-date ...
#   (or via the API: scan_reliability_source + run(reliability_sources=...))
# Network health: telemetry + device syslog + DNS, any format
python -m umbra_platform scan-network --source telemetry.csv --name tel --out tel.map.json
python -m umbra_platform run --pack network --network-source telemetry.csv=tel.map.json \
       --network-source syslog.log=sys.map.json --base-date ... [--maintenance maint.json]
# Code review: commits / PRs as JSON lines (see packs/code/scanner.py for the shape)
python -m umbra_platform run --pack code --changes changes.jsonl --base-date ... \
       [--languages langs.json] [--sarif scanners.json]
```
Several groups at once: `--pack security,reliability,code,network` gives ONE
set of incidents under ONE daily cap.

## 4. Read the output

`result.json` is RunOutputV1:
- `incidents` with `status == "alert"`: what a human should look at (at most
  10 a day for anything not code-confirmed malicious; `escalation_days`
  are updates to an alert already raised);
- `cases`, `findings`: the evidence behind each incident;
- `watchlist`: near misses (single strong signals), never a page;
- `manifest`: every version and hash; the same input gives the same bytes.
The daily digest of alerts that did not fit the cap: `umbra_core.alerting.cap_report`.

## 5. How to judge it on your logs

1. Pick periods where you KNOW what happened (incident tickets, red-team
   exercises, pen tests) and periods you believe are clean.
2. Run once, record: did each known incident become an alert (and how
   fast)? How many alerts per day in the clean periods, and how many of
   those a human would call worth looking at?
3. Change nothing between runs except what you decide on purpose; the
   manifest tells you exactly what ran. Feed analyst decisions back with
   `umbra_core.alerting.Disposition` (benign dispositions suppress only
   what the analyst saw).

## 6. For other teams' agents

`python -m umbra_platform.mcp_server` exposes the same through MCP (read
only: list packs, onboard a source, run detection, get a case, get the
manifest, propose an action; no tool approves or executes anything).

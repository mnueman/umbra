# Subagent: Inventory DayRecord fields for assembler

Source: agent-aa9fd32e4cdd198fa.jsonl

## Task given to the subagent (verbatim)

Read-only research task. Do NOT modify any file.

Codebase: C:\Users\okori\umbra\dev\code (Python). Package `umbra_core/` is a security anomaly-detection library; `umbra_val/` is the synthetic test harness. The endpoint detection engine consumes `DayRecord` objects (one per entity per day), defined in `umbra_core/records.py`. The harness generator `umbra_val/generate.py` creates them synthetically (function `generate`, plus `_v2_extend`/`_v3_extend`/`_v5_extend`-style helpers and attack injection functions). `umbra_core/ocsf.py` parses raw logs into normalised OCSF event dicts (`_ev` shape, parsers `parse_*`, `normalise`) and has `aggregate(events)` / class `Aggregator` producing per (user, ISO-date) counts, plus `receipt_metrics`, `seq_of_line`. `umbra_core/catseq.py` builds category sequences from text. `umbra_val/roundtrip.py` renders DayRecords back to ECS JSON for a subset of fields.

Goal: I am going to write `umbra_core/assemble.py` that builds complete DayRecords from OCSF events. I need an exact inventory to design it.

Produce, for EVERY field of `umbra_core.records.DayRecord` (exclude nothing; there are about 62):
1. Core read sites: which `umbra_core/*.py` modules/functions read it (grep `\.fieldname\b` and also `getattr(..., "fieldname"`), with file:line for each (cap at 6 per field, then say "+N more").
2. Generator semantics: precisely how `umbra_val/generate.py` (and the world builders in `umbra_val/exec_cred.py`, `impair.py`, `cov1517.py`) set it: e.g. is `new_host` "dest_host never seen by this user in days before this one" or "not in train window" or a random draw? Is `dest_host` the single most notable host of the day? Is `categories` an ordered sequence of semantic event categories? For first-seen flags this matters a lot: quote the generating code line(s) with file:line.
3. Already derivable today: does `ocsf.aggregate`/`Aggregator.result()` (or `receipt_metrics`, `catseq`) already compute it from events? Name the key it uses.
4. Which OCSF class_uid / normalised event attribute (from the `_ev` dicts in ocsf.py) would carry the information, or "context" if it is enrichment (team, privileged, critical, change_ticket registry, approved_tool, intel_hit), or "not derivable from events" with reason.

Also report:
- The exact keys returned by `Aggregator.result()` and the key format (e.g. "user|YYYY-MM-DD").
- The exact shape of the normalised `_ev` dict (all keys) in ocsf.py.
- How `registries` (returned by generate) are structured and which core functions read them.
- How `day` (int) relates to dates anywhere in the code (e.g. roundtrip `_day_iso`, base date 2026-11-01).

Output format: a markdown table with columns: field | core reads | generator semantics (with file:line) | derivable now (key) | OCSF source. Then the extra sections. Be precise and quote code; do not guess. If something is ambiguous, say so. Keep the report under ~2500 words.

## Final report (verbatim)

## DayRecord field inventory for writing `umbra_core/assemble.py`

`umbra_core/records.py:24-111` defines 62 fields. Nothing was modified. "GA" means generate.py. "Agg" means `Aggregator.result()` (ocsf.py:973-1060).

Fields read dynamically through name lists:
- **FEATURE_NAMES** (features.py:36-44) is read with `getattr` at features.py:50, 148, 155, 165, 177, 318, 356, 435 and 440. It covers 19 counts: logons, failed_logons, distinct_accounts, distinct_hosts, rdp_logons, off_hours_logons, proc_execs, powershell, cloud_api_calls, distinct_apis, egress_mb, distinct_egress_dests, discovery_queries, file_reads, archive_events, persist_events, uac_events, log_clears, file_mods.
- **RARITY_FIELDS** (features.py:45) is read with `getattr` at features.py:380 (the train-window counts) and detectors.py:608 (`rarity`). It covers dest_host, process, api_name, egress_dest, persist_artifact, elev_process.

These dynamic reads are tagged [FN] and [RF] below.

| field | core reads | generator semantics | derivable now (key) | OCSF source |
|---|---|---|---|---|
| user_id | Everywhere (detectors.py:462, 499, 526; logging_channel.py:135, 146; risk; triage), about 95 sites | `f"u{uid:03d}"` GA:327 | Yes, the first half of the key `user\|day` | `_ev["user"]`. The fallback is `host:<host>`, then `src_ip`, then `?` (ocsf.py:996) |
| day | Everywhere (train windows detectors.py:525; `season_bucket(r.day)` features.py:356, logging_channel.py:136, 146; multiday), about 236 sites | int, 0..n_days-1 (`for day in range(cfg.n_days)` GA:452). Weekday is `day % 7 < 5` (GA:458) | Partly. Agg keys on an ISO date string, not an int | `_ev["day"]` (YYYY-MM-DD) |
| team | features.py:318, 322, 438 (peer baselines) | `ent.team`, 0-7, 25 entities each (GA:313, 327) | No | context (HR/org) |
| privileged | risk.py:434, 510, 523, 561, 610; triage.py:497, 670 (+4 more) | Per entity, `rng.random() < 0.12` (GA:316) | No | context |
| critical | risk.py:128, 434, 511, 523, 562; triage.py:497 (+5 more) | Per entity, `< 0.10` (GA:317) | No | context (asset criticality) |
| logons | [FN] only | `int(base_logons*season*dow_mult*jitter)` GA:462. Successful logons only (see the note below the table) | Yes, `logons`. It counts every 3002 event, including failures (ocsf.py:1010). roundtrip.py:159 states agg.logons = logons + failed_logons + rdp_logons | 3002 |
| failed_logons | [FN]; detectors.py:358, 360, 364, 379 (vol/peer/trend/disagreement); config.py:60 | Exponential draw GA:463. spray adds 45-120 (GA:550). Ramp and slowramp add to it (GA:590, 753) | Yes, `failed_logons` (`status=="failure"`) | 3002 `status` |
| distinct_accounts | [FN] only | `max(1, int(gauss(1.5, 0.7)))` GA:501, independent of everything else. spray adds 25-60 (GA:551) | No | 3002, distinct target user per source. Needs src-keyed grouping. No parser sets a target-account attribute separate from `user` |
| distinct_hosts | [FN]; multiday.py:139 | `max(1, int(gauss(2.2, 0.8)))` GA:464, independent of dest_host. new_joiner adds 2 (GA:521) | No | 3002 has no destination-host attribute in `_ev`. Only 4001 (5156) and Sysmon 10 carry `host`. Not derivable from current events |
| new_host | **No core reads** (grep finds 0 hits in umbra_core and umbra_val) | **Random draw**: `new_host = rng.random() < 0.02` (GA:465). When True, dest_host is a pool host not in `ent.known_hosts`, a static per-entity list (GA:467-469). It does not mean "not seen on earlier days" or "not in the train window". It is also forced True without changing dest_host on new_joiner (GA:520), change_ticket (GA:539) and chain (GA:577). rdp sets it True with an unknown host (GA:560-562) | No | Derived from history. Core actually uses a train-window first-seen check (`rarity_counts`, detectors.py:530-534) |
| dest_host | [RF] (rare_dest_host detectors.py:385); multiday.py:140, 244 | One draw from known_hosts per day (GA:466). It is not the "most notable" host, just one random choice. rdp overrides it (GA:561). The change_tickets registry is keyed `(dest_host, day)` (GA:531, 541) | No | 3002 has no destination-host attribute today. `host` exists only on 4001 (5156) and 1007 open (Sysmon 10) |
| rdp_logons | [FN]; detectors.py:370 | `int(logons*0.05)` with probability 0.5 (GA:470). rdp attack adds 6-18, chain adds 4-10 | Yes, `rdp_logons`: logon_type "10" and not a failure (ocsf.py:1021) | 3002 `logon_type` |
| off_hours_logons | [FN]; detectors.py:341, 560; triage.py:322 | `int(logons*U(0, 0.06))` GA:471, plus travel, rdp and E4-gated cov additions | Yes, `off_hours_logons`. Requires `hour` (set only by ECS and linux_auth) and WORK_HOURS=(7,19) (ocsf.py:914). Failures excluded | 3002 `hour`, plus context (work hours) |
| new_country | triage.py:322, 350 | Random, `< 0.01` (GA:472). Forced True on travel (GA:524) | No | Not derivable. No geo attribute exists. Would need src_ip enrichment plus history |
| proc_execs | [FN]; detectors.py:371, 584, 638, 640, 664 | `base_procs*dow_mult*jitter` GA:473 | Yes, `proc_execs` (1007, excluding activity script/open) | 1007 |
| powershell | [FN]; detectors.py:328, 342, 366, 664; cov1517.py:225 | `procs*U(0.02, 0.10)` GA:474, with additions on many attacks | Yes, `powershell` (regex on `process`) | 1007 `process` |
| process | [RF]; detectors.py:318, 327, 340, 344, 572, 773 (+6 more incl. multiday.py:144, 281; cov1517.py:206, 224) | One random choice from known_processes (GA:475). Attacks and tools override it with "the" process (GA:534, 555; _cov_shape). One process per day | No | 1007 `process`. Ambiguous: a selection rule is needed to pick one per day |
| lsass_access | detectors.py:334, 650; lsass_tool.py:77 | False, then True on lsass/chain attacks, admin procdump (GA:697) and T1134 | Yes, `lsass_access` = 1: 1007 open, target lsass, `lsass_read(mask)` (ocsf.py:1032) | 1007 `activity=open`, `target_process`, `granted_access` |
| cloud_api_calls | [FN]; detectors.py:562, 564 | GA:476 | Yes, `cloud_api_calls` | 6003 |
| distinct_apis | [FN] | `min(len(known_apis), max(1, int(gauss(3, 1))))` GA:477, independent of the calls | Yes, `distinct_apis` | 6003 `api_operation` |
| new_api | **No core reads** (only umbra_val sets it: exec_cred.py:25, impair.py:29, cov1517.py:36) | Random, `< 0.03` (GA:479). In benign days api_name still comes from known_apis (GA:480), so new_api=True does not match a new api_name. Cov/bundles set it True with `ec2:RunInstances` (GA:998) | No | History-derived; core uses rarity_counts |
| api_name | [RF] (rare_api detectors.py:387); detectors.py:788 (API_MAP) | Random choice from known_apis (GA:480). Cov overrides it | No | 6003 `api_operation`, format `svc:Op`. Needs a pick rule |
| egress_mb | [FN] (log1p); detectors.py:358, 365, 378; multiday.py:134; config.py:60 | Lognormal draw GA:481, plus scheduled_job x6-10, exfil x20-50 and ramps | Partly: Agg gives `egress_bytes` (sum of `bytes_out`), so MB = /1e6 (roundtrip.py:174). No "outside org" filter | 4001/4002 `bytes_out`. Note that 4002 web_access `bytes_out` is response size |
| distinct_egress_dests | [FN] | `max(1, int(gauss(3, 1.2)))` GA:482; exfil adds 4 | Yes, `distinct_egress_dests` (distinct `dst_ip`) | 4001/4002 `dst_ip` |
| new_egress_dest | triage.py:348 (verify_reason, scheduled_job) | Random, `< 0.02`. When True the destination becomes a random `10.4-9.x.x` (GA:483-487). exfil forces True | No | History-derived |
| egress_dest | [RF]; detectors.py:388; multiday.py:134, 168, 207 | Random choice from 4 known destinations (GA:484). exfil uses an intel destination (GA:569) | No | 4001 `dst_ip`. Needs a pick rule |
| archive_process | triage.py:347 | Bool. True on scheduled_job (GA:530), exfil (571), collect (726) | No (Agg has only the `archive_events` count) | 1001 `archive=True` (archive_events>0 would be a proxy; the semantics differ) |
| discovery_queries | [FN]; detectors.py:367, 375, 380; multiday.py:140 | `int(gauss(6, 3))` GA:488, plus bundles +45 and chain +40-90 | No. catseq's `_DISCOVERY` regex counts per event as a category (catseq.py:75, 105) | 1007 `cmd_line` regex |
| categories | detectors.py:343, 553, 707, 729, 947, 986; features.py:384 (Markov) | **Ordered** Markov walk: starts "logon", BENIGN_NEXT transitions, length `min(max(6, int(logons*0.35)+procs//20), 60)` (GA:491-495). Attack segments are **appended at the end** (e.g. GA:552, 557, 712) | Yes, `catseq.sequences(events, line_times, collapse)` keyed `user\|day`. Not wired into scoring (catseq.py:22). Real sequences are about 613 long versus a generator median of 17 | All classes via `category_of` (3002, 1007, 6003, 1001 read, 1006, 1008, 4001, 4002 outbound) |
| cmdline | detectors.py:318, 324, 587, 594; exec_cred.py:226; impair.py:224 (+5) | Benign value is **exactly** `f"{process} --user {user_id}"` (GA:512). `_cmdline_first_seen` (detectors.py:312-318) treats any other shape as first-seen, so real command lines would trip the T1036.005/.011 gate | No | 1007 `cmd_line` |
| user_agent | triage.py:198, 212 (injection scan) | Constant Mozilla string (GA:513), sometimes replaced by injection text | No | 4002 `user_agent` |
| benign_change | triage.py:337-358 | "" or "new_joiner" (GA:519), "sanctioned_travel" (GA:523, while the records.py:56 comment says "travel"), "scheduled_job", "approved_admin_tool", "change_ticket". "reorg" is never set | No | context (change system claim) |
| change_ticket | triage.py:338, 347; multiday.py:266 | True on scheduled_job and change_ticket rolls (GA:529, 540). cov1517 twins set it with no registry entry (umbra_val/cov1517.py:71) | No | context: ticket registry lookup |
| approved_tool | detectors.py:646; cov1517.py:200, 212, 218; triage.py:340 | True on approved_admin_tool, where process comes from approved_tools (GA:534-535) | No | context: approved-tool registry versus `process` |
| intel_hit | detectors.py:337; risk.py:432; triage.py:324, 504, 695 | True only on exfil, with egress_dest in intel_dests (GA:569-570) | No | context: intel list versus 4001 `dst_ip` |
| file_reads | [FN]; detectors.py:369; multiday.py:144 | rng2 gauss GA:674; collect multiplies it | Yes, `file_reads` (1001 activity read) | 1001 |
| archive_events | [FN]; detectors.py:382 | +1 if archive_process, +1 on a 1% roll, collect +3-8 (GA:683-686, 725) | Yes, `archive_events` | 1001 `archive` |
| persist_events | [FN]; detectors.py:381, 394 (RARE_REQUIRES) | Vendor task 1.5% (GA:687); persist attack +2 | Yes, `persist_events` (any 1006) | 1006 |
| persist_artifact | [RF]; detectors.py:389, 590, 768 | Vendor task name or `\Microsoft\Windows\SvcHost###` (GA:689, 711) | No | 1006 `job_name`. Needs a pick rule |
| uac_events | [FN]; detectors.py:368, 395, 552, 818 | Consent prompts (GA:690-692); privesc adds 1-3 | No | Not emitted by any parser today. linux sudo carries `elevated=True` on 1007 |
| elev_process | [RF]; detectors.py:336, 390, 552, 808, 817 | "consent.exe" or "fodhelper.exe" or an ELEV_MAP value | No | 1007 `elev_process` (linux_auth sudo only, ocsf.py:434) |
| log_clears | [FN]; detectors.py:335; logging_channel.py:201, 295 | Admin 0.4% (GA:693); stealth/chain2 (GA:719); mimikatz-drop sets 1 | **No**: Agg has no 1008 branch (ocsf.py:1007-1049) | 1008 `activity="clear"` (EID 1102, ocsf.py:338) |
| file_mods | [FN]; detectors.py:372, 664; cov1517.py:226 | rng2 (GA:677); impact x15+2000 | Yes, `file_mods` (1001 not read, which includes archive creates) | 1001 |
| vol_log_events | logging_channel.py:137, 160, 192, 205, 235, 274 (+3) | rng3 base_vol (GA:748); zeroed on stealth, outage and quiet variants | Yes, `receipt_metrics` `vol_log_events`. Keyed **`stream\|day`** (auditd, auditd:node, cisco_ios), not by user | RECEIPT (sequence numbers) |
| seq_gap_max | logging_channel.py:164, 193, 245, 248, 250 | The stealth seq_jump, the rollover roll_jump, and the flood | Yes, receipt_metrics `seq_gap_max` | RECEIPT |
| heartbeat_missed | logging_channel.py:171, 176, 187, 244, 247 | Stealth, outage day 44, restart 0.5% | No | Not derivable from events. Needs agent heartbeat telemetry |
| auditd_lost_delta | logging_channel.py:168, 255 | 1% roll (GA:792-793) | No | Not parsed. Would come from the auditd DAEMON/`lost` counter |
| tamper_event | logging_channel.py:176, 187, 229, 242, 244, 264 (+4) | OR of the per-ID flags (GA:765, 772, 1108) | No | 1008 (1102). Other IDs are not parsed |
| tamper_1102 | **No reads** | Set when a clear wrote its tombstone (GA:763, 771) | No | 1008 EID 1102 |
| tamper_104 | **No reads** | **Never set True** anywhere | No | Not parsed (System 104) |
| tamper_1100 | logging_channel.py:232; risk.py:142 | service-stop (GA:1105) | No | Not parsed |
| tamper_7036 | logging_channel.py:232; risk.py:143 | service-stop | No | Not parsed |
| tamper_6006_no_6005 | logging_channel.py:233; risk.py:144 | service-stop | No | Not parsed |
| clear_tombstone_written | **No reads** | GA:695, 720, 764 | No | 1008 present (1102) |
| log_full_event | logging_channel.py:196, 242; risk.py:279 (name list) | log-full variant (1104, GA:1119); benign 1105 at 0.2% for privileged | No | Not parsed |
| fwd_log_events | No direct reads (only the GAP_ROOT_EVIDENCE name list, risk.py:277) | `= vol_log_events`, then drop/lag adjustments (GA:833, 861, 885) | Yes, receipt_metrics `fwd_log_events` (when fwd_text is given) | RECEIPT |
| recon_missing_interior | detectors.py:338; logging_channel.py:180 | renum/lag/dedupe (GA:862, 874, 890) | Yes, receipt_metrics `recon_missing_interior` | RECEIPT |
| recon_missing_head | **No reads** | Rotation 0.5% (GA:887) | No (receipt_metrics does not compute it) | RECEIPT |
| auth_dll_load | cov1517.py:199 | Only the umbra_val/cov1517 world (lines 49, 69), `"hook:dll"` | No | 1006 registry (source_map.py:82). Not parsed: Sysmon 13 is kept only for Run/Winlogon keys |
| parent_process | cov1517.py:206 | cov1517 world only (lines 52, 75) | No | 1007 parent name. Not parsed |
| tcc_modify | cov1517.py:212 | cov1517 world only | No | 1001 `file_name` matching TCC.db |
| authorized_keys_write | cov1517.py:218 | cov1517 world only (int) | No | 1001 `file_name` matching authorized_keys, activity not read |

**Logon semantics conflict.** In the generator, `logons` is successful logons only, and `rdp = int(logons*0.05)` is a fraction of it, not a disjoint count. The round-trip test treats them as disjoint and states `aggregate.logons = DayRecord.logons + failed_logons + rdp_logons` (roundtrip.py:226). assemble must pick one rule. The roundtrip inverse is logons = agg.logons - failed - rdp.

`source_map.FIELD_MAP` (source_map.py:42-85) already documents the intended OCSF class and attribute for 41 fields. It is worth reusing.

## Aggregator.result() keys
- **Key format:** `f"{k[0]}|{k[1]}"`, i.e. `"<user>|YYYY-MM-DD"` (ocsf.py:1060), sorted.
- **User fallback** (ocsf.py:996): the user, else `"host:"+host`, else `src_ip`, else `"?"`. Sysmon 10 events take the user from the ProcessGuid map.
- **Value keys** (Counter, only nonzero ones are present): `logons`, `failed_logons`, `rdp_logons`, `off_hours_logons`, `lsass_access` (=1), `proc_execs`, `powershell`, `cloud_api_calls`, `file_reads`, `file_mods`, `archive_events`, `persist_events`, `egress_bytes`.
- `distinct_apis` and `distinct_egress_dests` are added only when the sets are non-empty (ocsf.py:1051-1057).
- No other field is produced. Class 1008 events and 4003 events are not counted at all.
- `release_before(day)` gives the same shape for streaming.
- `catseq.sequences` uses the same `user|day` key and fallback.
- `receipt_metrics` uses `"<stream>|<day>"`, where stream is `auditd`, `auditd:<node>` or `cisco_ios` (ocsf.py:1158-1167, 1196). That is a host stream, not a user, so mapping it onto a user is an open design question.

## The `_ev` shape
Base keys (ocsf.py:61-68): `class_uid`, `source_format`, `line`, `user` ("-" becomes ""), `day` (YYYY-MM-DD, UTC).

Extra kwargs seen across the parsers:
- `api_operation`, `status`, `src_ip`, `request`
- `process`, `cmd_line`, `activity` (script / open / read / update / create / clear), `target_process`, `granted_access`, `proc_guid`, `src_guid`
- `host`, `logon_type`, `hour`
- `dst_ip`, `bytes_out`, `action`
- `http_method`, `method`, `url_path`, `status_code`, `direction`, `user_agent`
- `query`, `qtype`, `rcode`
- `file_name`, `archive`, `job_name`, `persist_kind`
- `auth_host`, `auth_pid`, `auth_via`
- `elevated`, `elev_process`

Classes in use: 1001, 1006, 1007, 1008, 3002, 4001, 4002, 4003, 5019, 6003.

Gaps that matter for assemble:
- No event carries a destination host on a logon, a country/geo, a parent process, or any event ID beyond 1102 for tamper.
- `hour` is set only by ECS and linux_auth.

## registries
`generate()` returns this at GA:612-617:
```
{"approved_elevation": {"consent.exe","mmc.exe"},
 "change_tickets": set of (dest_host, day:int),
 "approved_tools": {"psexec.exe","admin-tool-v2.exe","backup-agent.exe"},
 "intel_dests": {"185.220.101.47","45.155.204.12","91.240.118.77"}}
```
- Core passes it through `pipeline.score_all` (pipeline.py:31, 133, 146, 152) into `triage_case` and `build_rubric` (triage.py:312, 515, 566, 699, 745).
- **No core function ever indexes a registry key.** `verify_reason` (triage.py:333-353) reads the precomputed DayRecord booleans `change_ticket`, `approved_tool`, `archive_process`, `new_egress_dest` and `new_country` instead.
- detectors.py:817 hardcodes `{"consent.exe","mmc.exe"}` rather than reading `approved_elevation`.
- So assemble is where the registry lookups would actually happen: change_ticket from `(host, day)`, approved_tool from `process in approved_tools`, intel_hit from `egress_dest`/`dst_ip in intel_dests`.

## How `day` (int) maps to dates
- **Generator:** `day` is an index 0..59. The train window is `cfg.train_start <= day < cfg.train_days` (detectors.py:525). Weekday is `day % 7 < 5` (GA:458, and `season_bucket` at features.py:61-72), so day 0 is treated as the first weekday.
- **Roundtrip:** `_day_iso(day) = date(2026,11,1) + timedelta(days=day)` (roundtrip.py:30-32, `_BASE="2026-11-01"`). tools/diag/raw_e2e.py:12 imports it.
- **Weekday mismatch:** 2026-11-01 is a **Sunday**. Under that mapping, the generator's "weekday" days 0-4 fall on Sun-Thu, so the calendar weekday does not match `season_bucket`.
- **sources_synth:** uses a different base, `datetime(2026,11,20)` (sources_synth.py:31-41).
- **No inverse exists.** Nothing in the code maps an ISO date back to the int `day`, so assemble needs an explicit epoch (base date) parameter and has to decide how weekdays are bucketed.
- `DayRecord.key()` returns `f"{user_id}:{day}"` with a colon (records.py:113-114). The aggregate key uses `|` and an ISO date.

## Assembly hazards
1. new_host, new_api, new_egress_dest and new_country are random draws, not history-derived. new_host and new_api are never read by core. Core first-seen logic recomputes rarity from train-window `rarity_counts` on dest_host, process, api_name, egress_dest, persist_artifact and elev_process. Those single-value fields need a deterministic "pick the notable value of the day" rule, which the generator does not define. It just draws one value per day.
2. The benign cmdline convention `"{process} --user {user_id}"` is load-bearing in `_cmdline_first_seen`. Real command lines will fire the T1036.005/.011 first-seen gate unless that check changes.
3. tamper_1102, tamper_104, clear_tombstone_written and recon_missing_head are never read by core. tamper_104 is never set by the generator.

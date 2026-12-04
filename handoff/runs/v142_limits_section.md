Claimed (tactic, sub-technique) pairs: 280/618. Results hash of the run these numbers come from: `ead365d0c6c8a3e1c6a53fa1cb4537f0047ee323ccd9a36f8b0133461e25fe31`.

Columns: detectors registered per engine (endpoint / perimeter / agnostic; which of them can RUN depends on the source, see api.onboard_source); claimed pairs over the ATT&CK total; scored-world behavioural attack days surfaced as a case the same day (endpoint world); perimeter campaigns recalled; precision_day range of the tactic's endpoint detectors that fired on the scored world.

| Agent (tactic) | Detectors E/P/A | Pairs | Scored attack days | Perimeter | Detector precision |
|---|---|---|---|---|---|
| Reconnaissance | 0/15/1 | 11/34 | - | 28/33 | - |
| Resource Development | 0/20/0 | 14/41 | - | 39/46 | - |
| Initial Access | 3/0/0 | 3/11 | - | 8/9 | min 0.34, median 0.46 (n=3) |
| Execution | 4/0/0 | 12/44 | 3/3 | - | min 0.49, median 0.69 (n=3) |
| Persistence | 6/0/0 | 56/91 | 0/4 | - | min 0.86, median 0.94 (n=3) |
| Privilege Escalation | 5/0/0 | 51/83 | 4/4 | - | min 0.93, median 0.95 (n=3) |
| Stealth | 7/0/0 | 38/118 | 9/9 | - | min 0.50, median 1.00 (n=7) |
| Impair Defenses | 2/0/0 | 12/38 | 12/15 | - | min 1.00, median 1.00 (n=1) |
| Credential Access | 7/0/4 | 8/50 | 5/14 | - | min 0.45, median 0.86 (n=6) |
| Discovery | 5/0/4 | 12/15 | 2/2 | - | min 0.00, median 0.93 (n=4) |
| Lateral Movement | 4/0/0 | 12/14 | 2/5 | - | min 0.46, median 0.56 (n=3) |
| Collection | 4/0/1 | 20/24 | 1/4 | - | min 0.00, median 0.44 (n=3) |
| Command and Control | 2/4/2 | 18/27 | - | 9/12 | min 1.00, median 1.00 (n=1) |
| Exfiltration | 5/0/2 | 3/10 | 23/85 | 6/9 | min 0.00, median 0.50 (n=5) |
| Impact | 2/0/1 | 10/18 | 4/13 | - | min 0.69, median 0.69 (n=1) |

Depth worlds (planted attack variants, fired / surfaced; "no-bundle" = without the synthetic corroborating activity, i.e. how often the rule alone opens a case):

* **Execution**: exec_cred: 25/25 fired, 25/25 surfaced
* **Persistence**: cov: 11/11 fired, 11/11 surfaced
* **Privilege Escalation**: cov: 5/5 fired, 5/5 surfaced
* **Impair Defenses**: impair: 39/39 fired, 38/39 surfaced
* **Credential Access**: exec_cred: 15/15 fired, 15/15 surfaced
* **Discovery**: depth4: 33/33 fired, 33/33 surfaced; depth4 no-bundle: 33/33 fired, 5/33 surfaced
* **Lateral Movement**: depth4: 32/32 fired, 31/32 surfaced; depth4 no-bundle: 32/32 fired, 5/32 surfaced
* **Collection**: depth4: 46/46 fired, 46/46 surfaced; depth4 no-bundle: 46/46 fired, 5/46 surfaced
* **Command and Control**: depth4: 32/32 fired, 32/32 surfaced; depth4 no-bundle: 32/32 fired, 5/32 surfaced
* **Impact**: depth4: 28/28 fired, 28/28 surfaced; depth4 no-bundle: 28/28 fired, 4/28 surfaced

Per-agent limits:

* **Reconnaissance**: Perimeter engine only (scans, harvesting, lookalike domains, CT logs), run by detect_events(perimeter=...). Needs edge, authoritative-DNS, mail-gateway, proxy or CT-feed telemetry.
* **Resource Development**: Perimeter engine only (newly registered and lookalike domains, certificates), run by detect_events(perimeter=...). No endpoint visibility by design.
* **Initial Access**: Few endpoint detectors (failed-logon volume, peer and trend). Password spraying is a strong single signal that the corroboration gate holds back: it lands on the watchlist, not the case queue.
* **Execution**: Command-line RULEs for the T1059 family; strong on the planted variants. Interpreter use is common admin activity: the RULEs corroborate, they never open a case alone.
* **Persistence**: Many claimed pairs (value maps, cov rules), but the scored world's behavioural persistence attack surfaced 0/4 same-day (1 within 2 days): rare-artifact evidence plus peer evidence is often below 3 independent channels. Check the watchlist.
* **Privilege Escalation**: Strong on the scored world (4/4) and value maps (UAC binaries, elevation processes).
* **Stealth**: Telemetry-gap and log-tamper detection is strong (stealth variants 9/9). Surgical single-record event-log deletion (eventlogedit) is invisible by design (0/3): nothing remains in the event stream.
* **Impair Defenses**: Command-line RULEs for disabling logging, auditing and security tools. ATT&CK v19 numbering (T1685, T1686); the agnostic engine's cloud API rules map there too.
* **Credential Access**: Only the OS credential-dumping family (T1003, 8 pairs). The remaining 42 sub-techniques were not built (the drafting step was stopped by a safety classifier). lsass access is caught by the dump-tool pattern; procdump of lsass looks like the documented admin twin and is not anchored.
* **Discovery**: Command-line enumeration forms (net user /domain, AdFind, cloud CLI list calls). Admins enumerate too: the twins are the single-object lookups, but expect admin enumeration on real data. Renamed tools (AdFind as ad.exe) evade.
* **Lateral Movement**: Tool and LOLBin forms (PsExec with credentials, WinRM, DCOM, pass-the-hash and pass-the-ticket tool syntax). Reverse-connect VNC and token-passing automation are known false-positive sources.
* **Collection**: Password-protected archives, mailbox export and forwarding rules, SMB relay and ARP or DHCP poisoning tools, database dumps to temp paths. Users legitimately password-protect archives.
* **Command and Control**: Tunnels and proxies (port proxy, ssh -R, chisel), encrypted shells, remote-access tools. ngrok and cloudflared are uncovered (their technique has no sub-techniques); developers' port proxies and admin AnyDesk deployments will fire.
* **Exfiltration**: Daily volume spikes are caught (4/4); low-and-slow ramps mostly are not (ramp 13/36, slowramp 6/45 same-day). The multi-day windows and the watchlist recover part of it.
* **Impact**: Disk wipes, lifecycle-rule deletion, defacement, floods, miners. Mass encryption is volume-based (vol_file_mods, T1486 technique level); the impact ramp surfaced 4/13 same-day.

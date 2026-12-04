"""Render the per-agent measured-limits section of INTEGRATION.md from the
JSON that tools/measured_limits.py writes. Every number comes from that
JSON (a validation run record); the NOTES below are the qualitative limits
found while building v14, each tied to a measurement in HANDOFF-NOTES.md.
usage: python -I tools/limits_markdown.py limits.json > section.md"""
import json
import sys

d = json.load(open(sys.argv[1]))
NOTES = {
    "Reconnaissance": "Perimeter engine only (scans, harvesting, lookalike domains, CT logs), run by detect_events(perimeter=...). Needs edge, authoritative-DNS, mail-gateway, proxy or CT-feed telemetry.",
    "Resource Development": "Perimeter engine only (newly registered and lookalike domains, certificates), run by detect_events(perimeter=...). No endpoint visibility by design.",
    "Initial Access": "Few endpoint detectors (failed-logon volume, peer and trend). Password spraying is a strong single signal that the corroboration gate holds back: it lands on the watchlist, not the case queue.",
    "Execution": "Command-line RULEs for the T1059 family; strong on the planted variants. Interpreter use is common admin activity: the RULEs corroborate, they never open a case alone.",
    "Persistence": "Many claimed pairs (value maps, cov rules), but the scored world's behavioural persistence attack surfaced 0/4 same-day (1 within 2 days): rare-artifact evidence plus peer evidence is often below 3 independent channels. Check the watchlist.",
    "Privilege Escalation": "Strong on the scored world (4/4) and value maps (UAC binaries, elevation processes).",
    "Stealth": "Telemetry-gap and log-tamper detection is strong (stealth variants 9/9). Surgical single-record event-log deletion (eventlogedit) is invisible by design (0/3): nothing remains in the event stream.",
    "Impair Defenses": "Command-line RULEs for disabling logging, auditing and security tools. ATT&CK v19 numbering (T1685, T1686); the agnostic engine's cloud API rules map there too.",
    "Credential Access": "Only the OS credential-dumping family (T1003, 8 pairs). The remaining 42 sub-techniques were not built (the drafting step was stopped by a safety classifier). lsass access is caught by the dump-tool pattern; procdump of lsass looks like the documented admin twin and is not anchored.",
    "Discovery": "Command-line enumeration forms (net user /domain, AdFind, cloud CLI list calls). Admins enumerate too: the twins are the single-object lookups, but expect admin enumeration on real data. Renamed tools (AdFind as ad.exe) evade.",
    "Lateral Movement": "Tool and LOLBin forms (PsExec with credentials, WinRM, DCOM, pass-the-hash and pass-the-ticket tool syntax). Reverse-connect VNC and token-passing automation are known false-positive sources.",
    "Collection": "Password-protected archives, mailbox export and forwarding rules, SMB relay and ARP or DHCP poisoning tools, database dumps to temp paths. Users legitimately password-protect archives.",
    "Command and Control": "Tunnels and proxies (port proxy, ssh -R, chisel), encrypted shells, remote-access tools. ngrok and cloudflared are uncovered (their technique has no sub-techniques); developers' port proxies and admin AnyDesk deployments will fire.",
    "Exfiltration": "Daily volume spikes are caught (4/4); low-and-slow ramps mostly are not (ramp 13/36, slowramp 6/45 same-day). The multi-day windows and the watchlist recover part of it.",
    "Impact": "Disk wipes, lifecycle-rule deletion, defacement, floods, miners. Mass encryption is volume-based (vol_file_mods, T1486 technique level); the impact ramp surfaced 4/13 same-day.",
}
rows = d["rows"]
print(f"Claimed (tactic, sub-technique) pairs: {d['pairs_total']}. Results hash of the run these "
      f"numbers come from: `{d['results_hash']}`.\n")
print("Columns: detectors registered per engine (endpoint / perimeter / agnostic; which of them can RUN depends on the source, see api.onboard_source); claimed pairs over "
      "the ATT&CK total; scored-world behavioural attack days surfaced as a case the same day "
      "(endpoint world); perimeter campaigns recalled; precision_day range of the tactic's endpoint "
      "detectors that fired on the scored world.\n")
print("| Agent (tactic) | Detectors E/P/A | Pairs | Scored attack days | Perimeter | Detector precision |")
print("|---|---|---|---|---|---|")
for r in rows:
    print(f"| {r['tactic']} | {r['endpoint']}/{r['perimeter']}/{r['agnostic']} | {r['pairs']} | "
          f"{r['scored_recall']} | {r['perimeter_recall']} | {r['det_precision']} |")
print("\nDepth worlds (planted attack variants, fired / surfaced; \"no-bundle\" = without the "
      "synthetic corroborating activity, i.e. how often the rule alone opens a case):\n")
for r in rows:
    if r["depth"]:
        parts = "; ".join(f"{k}: {v}" for k, v in r["depth"].items())
        print(f"* **{r['tactic']}**: {parts}")
print("\nPer-agent limits:\n")
for r in rows:
    print(f"* **{r['tactic']}**: {NOTES[r['tactic']]}")

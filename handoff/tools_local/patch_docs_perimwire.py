"""Doc updates for the perimeter wiring (run from the repo root)."""
import pathlib


def sub(path, old, new, count=1):
    p = pathlib.Path(path)
    t = p.read_text(encoding="utf-8")
    assert t.count(old) == count, (path, old[:70], t.count(old))
    p.write_text(t.replace(old, new), encoding="utf-8", newline="\n")


# ---- INTEGRATION.md 4.1
sub("INTEGRATION.md",
    "| 5019 | Device config state change | parsed (Cisco IOS) but no detector consumes it yet; network-device COMMANDS are read by the agnostic engine's DEVICE_CMD_RULE from mapped events |",
    "| 5019 | Device config state change | parsed (Cisco IOS) but no detector consumes it yet; network-device COMMANDS are read by the agnostic engine's DEVICE_CMD_RULE from mapped events |\n"
    "| 4009 | Email activity (perimeter) | `activity` (smtp_command / message) and the fields in section 5e |\n"
    "| 999001, 999002 | Umbra extensions (perimeter): CT log entry, dangling DNS record | `domain`, `issuer`, `domain_age_days` (section 5e) |\n\n"
    "Perimeter events (classes 4001 / 4002 / 4003 with `direction`, 4009,\n"
    "999001, 999002) carry the additional fields listed in section 5e and\n"
    "are read only when `detect_events` is given `perimeter=`.")
# ---- INTEGRATION.md 4.2
sub("INTEGRATION.md",
    "| `base_date` | ISO date, a Monday | day index 0 |",
    "| `base_date` | ISO date, a Monday | day index 0 |\n"
    "| `perimeter` | `perim_assemble.PerimeterInputs` | org profile (brands, domains, executives), service catalog, domain inventory, phishing-simulation registry, authorised AXFR secondaries, authorised test tickets; turns the perimeter engine on (section 5e) |")
# ---- INTEGRATION.md 10: decisions
sub("INTEGRATION.md",
    "   your data with the range-tuning procedure before trusting the volume.",
    "   your data with the range-tuning procedure before trusting the volume.\n"
    "7. **The perimeter queue is separate: 8 cases per day**\n"
    "   (`perimeter.PERIM_DAILY_BUDGET`), on top of the endpoint budget, with\n"
    "   a 2-day wait before an unserved case expires. Perimeter cases propose\n"
    "   P0 only (enrich, snapshot, open case); blocking a network or domain is\n"
    "   left to your analysts. Decide whether that queue goes to the same\n"
    "   team.\n"
    "8. **The perimeter engine needs your enrichments.** Domain age (WHOIS /\n"
    "   RDAP), the Tor relay list, and the mail / proxy content verdicts\n"
    "   (`tags`) come from systems you already run; without them the\n"
    "   detectors that read them stay silent, they never guess (section 5e).")
# ---- limits notes (tools/limits_markdown.py feeds INTEGRATION section 8)
for path in ("code/tools/limits_markdown.py", "INTEGRATION.md"):
    sub(path,
        "Perimeter engine only (scans, harvesting, lookalike domains, CT logs). Needs mail-gateway, proxy or CT-feed telemetry.",
        "Perimeter engine only (scans, harvesting, lookalike domains, CT logs), run by detect_events(perimeter=...). Needs edge, authoritative-DNS, mail-gateway, proxy or CT-feed telemetry.")
    sub(path,
        "Perimeter engine only (newly registered and lookalike domains, certificates). No endpoint visibility by design.",
        "Perimeter engine only (newly registered and lookalike domains, certificates), run by detect_events(perimeter=...). No endpoint visibility by design.")
# ---- STATE.md
sub("docs/STATE.md",
    "| b. Typed, versioned interfaces | DONE. `schemas.py` (schema 1.1.0), `api.py`: `onboard_source`, `detect_events`, `detect_records`. |",
    "| b. Typed, versioned interfaces | DONE. `schemas.py` (schema 1.1.0), `api.py`: `onboard_source`, `detect_events` (endpoint + agnostic + perimeter), `detect_records`, `detect_perimeter`. |")
sub("docs/STATE.md",
    "8. First real log: loghub OpenSSH_2k (public); both parsing paths find the\n   same brute force and 3 spraying /24s.",
    "8. First real log: loghub OpenSSH_2k (public); both parsing paths find the\n   same brute force and 3 spraying /24s.\n"
    "9. All three engines are behind `api.detect_events`. The perimeter engine\n"
    "   (Recon, Resource Development, network-side IA / C2 / Exfil) now runs\n"
    "   from normalised events (`perim_assemble.py`): on four synthetic worlds\n"
    "   of about 5.1M events each, 0 field disagreements and identical cases\n"
    "   (P-PERIMWIRE, all four criteria). The org (brands, domains,\n"
    "   executives) is an input, which exposed a v7 bug: look-alike detection\n"
    "   never matched a brand containing k, 0, 1, 3, 4, rn or vv. Fixed.\n"
    "10. `detect_events([])` used to crash inside the isolation forest; an\n"
    "   input with no endpoint records now skips that engine.")
print("docs patched")

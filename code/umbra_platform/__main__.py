"""Command line: python -m umbra_platform <command>

    packs                                   list the packs this build can run
    onboard --source RAW --name N [--out M.json]
                                            what one raw log source supports (detectors on / off, missing
                                            fields); for an UNKNOWN format also a proposed field mapping
                                            to review (its "sha256" is the approval)
    normalise --source RAW --out E.jsonl [--mapping M.json] [--year YYYY]
                                            raw log -> normalised events (one JSON object per line) for
                                            `run --pack security --events`; known formats need no mapping,
                                            unknown formats only with a reviewed mapping
    run --pack security --events E.jsonl --base-date YYYY-MM-DD [--registries R.json] [--out O.json]
                                            run packs on normalised events (one JSON object per line)
    run --pack reliability --metrics M.jsonl --base-date YYYY-MM-DD [--out O.json]
                                            the SRE pack on daily per-service rollups (one row per line)
    scan-network --source F --name N [--out M.json]
                                            propose the network field mapping for one raw source (review it)
    run --pack network --network-source F=M.json [...] --base-date YYYY-MM-DD [--maintenance X.json]
                                            the network health pack on raw telemetry / syslog / DNS logs, each
                                            with its reviewed mapping (approval = the mapping's sha256)
    run --pack code --changes C.jsonl --base-date YYYY-MM-DD [--languages L.json] [--sarif S.json]
                                            the code and config review pack on commits / PRs (one per line);
                                            L.json = {repo: [language profile, ...]}; S.json = {change_id: SARIF}

Output is the tool's RunOutputV1 as canonical JSON (schemas.canonical_json),
so two runs on the same input write the same bytes.
"""
from __future__ import annotations

import argparse
import json
import sys

from umbra_core.schemas import canonical_json

from . import api



def _read_text(path: str) -> str:
    """Raw log text: undecodable bytes become U+FFFD (never a crash)."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _read_jsonl(path: str) -> list:
    """JSON lines; lines that are not a JSON object are skipped and counted on stderr."""
    out, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                v = json.loads(line)
            except ValueError:
                bad += 1
                continue
            if isinstance(v, dict):
                out.append(v)
            else:
                bad += 1
    if bad:
        print(f"{path}: skipped {bad} line(s) that are not JSON objects", file=sys.stderr)
    return out


def _read_json(path: str):
    with open(path, encoding="utf-8", errors="replace") as fh:
        try:
            return json.load(fh)
        except ValueError as e:
            raise _UsageError(f"{path}: not valid JSON ({e})") from e


class _UsageError(Exception):
    pass


def _onboard(a) -> int:
    """Capability report for one raw source; unknown formats also get a
    proposed mapping (infer.scan) to review before normalising."""
    from umbra_core import infer
    from umbra_core.api import onboard_source
    from umbra_core.schemas import canonical
    with open(a.source, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    rep = {"capability": canonical(onboard_source(text, a.name))}
    from umbra_core import ocsf
    known = ocsf.normalise(text)
    rep["known_format_events"] = len(known["events"])
    if not known["events"]:
        rep["proposed_mapping"] = infer.scan(text, a.name, date_order=a.date_order)["mapping"]
        rep["next"] = ("unknown format: review proposed_mapping, save it as M.json, then "
                       "`normalise --source RAW --mapping M.json --out E.jsonl`")
    else:
        rep["next"] = "known format: `normalise --source RAW --out E.jsonl`"
    out = json.dumps(rep, indent=1, sort_keys=True, default=str)
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(out + "\n")
    else:
        print(out)
    return 0


def _normalise(a) -> int:
    """Raw log -> OCSF events (JSON lines). Unknown formats only with a
    reviewed mapping whose sha256 matches (an edited mapping is refused)."""
    from umbra_core import infer, ocsf
    with open(a.source, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    if a.mapping:
        m = _read_json(a.mapping)
        if not isinstance(m, dict):
            raise _UsageError(f"{a.mapping}: a mapping is a JSON object (the proposed_mapping from onboard)")
        res = infer.apply_mapping(text.splitlines(), m, approval=str(m.get("sha256", "")), year=a.year)
        if res.get("status") == "REFUSED":
            sys.stderr.write(f"mapping refused: {res.get('why', 'sha256 mismatch')}\n")
            return 2
        events = res["events"]
    else:
        events = ocsf.normalise(text, year=a.year)["events"]
        if not events:
            sys.stderr.write("no known format recognised: run `onboard` and pass --mapping\n")
            return 2
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        for e in events:
            fh.write(json.dumps(e, sort_keys=True) + "\n")
    sys.stderr.write(f"{len(events)} events written to {a.out}\n")
    return 0


def main(argv=None) -> int:
    """CLI entry. Bad input files give a one-line error and exit code 2,
    never a traceback."""
    try:
        return _main(argv)
    except (_UsageError, OSError) as e:
        print(f"umbra: {e}", file=sys.stderr)
        return 2


def _main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="umbra_platform")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("packs")
    ob = sub.add_parser("onboard")
    ob.add_argument("--source", required=True)
    ob.add_argument("--name", required=True)
    ob.add_argument("--out")
    ob.add_argument("--date-order", choices=("mdy", "dmy"),
                    help="day/month order of slash dates when the data cannot decide (see needs_review)")
    nz = sub.add_parser("normalise")
    nz.add_argument("--source", required=True)
    nz.add_argument("--out", required=True)
    nz.add_argument("--mapping")
    nz.add_argument("--year", type=int, default=2026)
    sn = sub.add_parser("scan-network")
    sn.add_argument("--source", required=True)
    sn.add_argument("--name", required=True)
    sn.add_argument("--out")
    r = sub.add_parser("run")
    r.add_argument("--pack", required=True, help="comma separated pack ids")
    r.add_argument("--events", help="JSON lines of normalised events (security)")
    r.add_argument("--metrics", help="JSON lines of daily per-service rollups (reliability)")
    r.add_argument("--changes", help="JSON lines of commits / pull requests (code)")
    r.add_argument("--languages", help="JSON file {repo: [language profile, ...]} (code)")
    r.add_argument("--sarif", help="JSON file {change_id: SARIF 2.1.0 document} (code)")
    r.add_argument("--network-source", action="append", default=[], help="RAW_FILE=MAPPING.json (network), repeatable")
    r.add_argument("--maintenance", help="JSON list of [device, day] planned-change entries (network)")
    r.add_argument("--base-date", required=True, help="ISO date of day index 0 (a Monday)")
    r.add_argument("--registries", help="JSON file with the verification registries")
    r.add_argument("--out", help="output file (default: stdout)")
    a = ap.parse_args(argv)
    if a.cmd == "packs":
        print(json.dumps(api.list_packs(), indent=1, sort_keys=True))
        return 0
    if a.cmd == "onboard":
        return _onboard(a)
    if a.cmd == "normalise":
        return _normalise(a)
    if a.cmd == "scan-network":
        m = api.scan_network_source(_read_text(a.source), a.name)
        text = json.dumps(m, indent=1, sort_keys=True)
        if a.out:
            with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text + "\n")
        else:
            print(text)
        return 0
    events, rows = [], None
    if a.events:
        events = _read_jsonl(a.events)
    if a.metrics:
        rows = _read_jsonl(a.metrics)
    changes = langs = sarif = None
    if a.changes:
        changes = _read_jsonl(a.changes)
    if a.languages:
        langs = _read_json(a.languages)
    if a.sarif:
        sarif = _read_json(a.sarif)
    nsrcs, maint = None, ()
    if a.network_source:
        nsrcs = []
        for spec in a.network_source:
            raw, _, mp = spec.partition("=")
            text = _read_text(raw)
            m = _read_json(mp)
            nsrcs.append((text, m, m.get("sha256", "")))
    if a.maintenance:
        mj = _read_json(a.maintenance)
        maint = [tuple(x) if isinstance(x, list) else x for x in (mj if isinstance(mj, list) else [])]   # bad ones counted by the pack
    regs = {}
    if a.registries:
        regs = _read_json(a.registries)
    out = api.run([p.strip() for p in a.pack.split(",") if p.strip()], events, a.base_date, regs,
                  metrics_rows=rows, changes=changes, languages=langs, sarif=sarif,
                  network_sources=nsrcs, maintenance=maint)
    text = canonical_json(out)
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    else:
        sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

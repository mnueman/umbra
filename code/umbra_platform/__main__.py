"""Command line: python -m umbra_platform <command>

    packs                                   list the packs this build can run
    run --pack security --events E.jsonl --base-date YYYY-MM-DD [--registries R.json] [--out O.json]
                                            run packs on normalised events (one JSON object per line)
    run --pack reliability --metrics M.jsonl --base-date YYYY-MM-DD [--out O.json]
                                            the SRE pack on daily per-service rollups (one row per line)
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


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="umbra_platform")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("packs")
    r = sub.add_parser("run")
    r.add_argument("--pack", required=True, help="comma separated pack ids")
    r.add_argument("--events", help="JSON lines of normalised events (security)")
    r.add_argument("--metrics", help="JSON lines of daily per-service rollups (reliability)")
    r.add_argument("--changes", help="JSON lines of commits / pull requests (code)")
    r.add_argument("--languages", help="JSON file {repo: [language profile, ...]} (code)")
    r.add_argument("--sarif", help="JSON file {change_id: SARIF 2.1.0 document} (code)")
    r.add_argument("--base-date", required=True, help="ISO date of day index 0 (a Monday)")
    r.add_argument("--registries", help="JSON file with the verification registries")
    r.add_argument("--out", help="output file (default: stdout)")
    a = ap.parse_args(argv)
    if a.cmd == "packs":
        print(json.dumps(api.list_packs(), indent=1, sort_keys=True))
        return 0
    events, rows = [], None
    if a.events:
        with open(a.events, encoding="utf-8") as fh:
            events = [json.loads(line) for line in fh if line.strip()]
    if a.metrics:
        with open(a.metrics, encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh if line.strip()]
    changes = langs = sarif = None
    if a.changes:
        with open(a.changes, encoding="utf-8") as fh:
            changes = [json.loads(line) for line in fh if line.strip()]
    if a.languages:
        with open(a.languages, encoding="utf-8") as fh:
            langs = json.load(fh)
    if a.sarif:
        with open(a.sarif, encoding="utf-8") as fh:
            sarif = json.load(fh)
    regs = {}
    if a.registries:
        with open(a.registries, encoding="utf-8") as fh:
            regs = json.load(fh)
    out = api.run([p.strip() for p in a.pack.split(",") if p.strip()], events, a.base_date, regs,
                  metrics_rows=rows, changes=changes, languages=langs, sarif=sarif)
    text = canonical_json(out)
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    else:
        sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

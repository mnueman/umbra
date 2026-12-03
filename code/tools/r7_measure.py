"""W-R7 measurement: perimeter RULE anchor positive restriction (P-R7).

One trial on the range world seed 20261132 (verified never read by any
tuned parameter: it appears only as prose naming the future seed in
PREREG-v10.md and VERIFY.md). Arms, all on the same generated world and
the same scored findings, all with the frozen gate (S=3 span, C1 CT lead
6 days via the build_cases defaults):
  OFF   frozen gate, no anchor (v10 shipped behaviour)
  ON    rule_anchor + anchor_channels = PERIMETER_ANCHOR_CHANNELS
  EXCL  rule_anchor + anchor_exclude = (P_WAF_VULN, P_TOR) (R7 exclusion
        form, for comparison only; the positive restriction governs)
Holdouts (20261201-03) are NOT read here: they are read once, after the
ship decision, by tools/r7_holdouts.py.

Usage: python tools/r7_measure.py
Writes: R7-results.json (range arms, audit, determinism, ship verdict)
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from umbra_val.config import PERIMETER_ANCHOR_CHANNELS
from umbra_val.perimeter import (DETECTORS, PERIM_GATE, backtest,
                                 build_cases, generate_perimeter,
                                 scanner_fps, score_findings)

RANGE_SEED = 20261132

_DET = {d["id"]: d for d in DETECTORS}


def _metrics(world, cases):
    bt = backtest(world, cases)
    return {
        "cases": bt["cases"],
        "cases_per_day": bt["cases_per_day"],
        "precision_day": bt["precision_day"],
        "recall_campaign": bt["recall_campaign"],
        "recall_campaign_non_lone": bt["recall_campaign_non_lone"],
        "false_benign": bt["false_benign"],
        "known_bad_cases": bt["known_bad_cases"],
        "scanner_fp": len(scanner_fps(world, cases)),
        "dropped_by_budget": bt["dropped_by_budget"],
        "queued_cases": bt["queued_cases"],
    }


def _is_tp(world, case):
    recs = {(r.key, r.day): r for r in world["records"]}
    bad_days = {(r.key, r.day) for r in world["records"]
                if r.known_bad and r.day >= 30}
    return any((case["key"], f[3]) in bad_days for f in case["findings"])


def _audit(world, on_cases, off_cases, scanner_on,
           anchor_channels=None, anchor_exclude=()):
    """Classify EVERY anchor-only case: in ON but not in OFF by (key, day).
    anchor_channels None = any channel qualifies (exclusion form)."""
    off_keys = {(c["key"], c["day"]) for c in off_cases}
    scanner_keys = {(c["key"], c["day"]) for c in scanner_on}
    recs = {(r.key, r.day): r for r in world["records"]}
    rows = []
    for c in on_cases:
        if (c["key"], c["day"]) in off_keys:
            continue
        tp = _is_tp(world, c)
        # Anchoring RULE findings: RULE family, pct >= 0.999, channel in
        # the positive-restriction allowlist (from the detector table, not
        # a hardcoded list). anchor_channels None = exclusion form: any
        # channel qualifies except the excluded detectors.
        anchors = sorted({f[0] for f in c["findings"]
                          if _DET.get(f[0], {}).get("family") == "RULE"
                          and f[2] >= 0.999
                          and f[0] not in anchor_exclude
                          and (anchor_channels is None
                               or _DET.get(f[0], {}).get("channel")
                               in anchor_channels)})
        rec = recs[(c["key"], c["day"])]
        if tp:
            kind = "TP"
        elif (c["key"], c["day"]) in scanner_keys:
            kind = "FP-scanner"
        else:
            kind = "FP-other"
        rows.append({
            "key": c["key"], "day": c["day"], "served_day": c["served_day"],
            "risk": c["risk"], "channels": c["channels"],
            "kind": kind, "anchor_detectors": anchors,
            "benign_tag": rec.benign_tag or "",
            "truth": rec.campaign if rec.known_bad else "",
        })
    return rows


def main():
    world = generate_perimeter(RANGE_SEED)
    findings = score_findings(world)
    gates = {
        "OFF": dict(PERIM_GATE),
        "ON": dict(PERIM_GATE, rule_anchor=True,
                   anchor_channels=PERIMETER_ANCHOR_CHANNELS),
        "EXCL": dict(PERIM_GATE, rule_anchor=True,
                     anchor_exclude=("P_WAF_VULN", "P_TOR")),
    }
    arms = {}
    cases = {}
    for name, gate in gates.items():
        cs = build_cases(world, findings, gate)
        cases[name] = cs
        arms[name] = _metrics(world, cs)
    # Determinism: rebuild ON, identical case set.
    on2 = build_cases(world, findings, gates["ON"])
    det = {(c["key"], c["day"]) for c in cases["ON"]} == \
        {(c["key"], c["day"]) for c in on2}
    audit = _audit(world, cases["ON"], cases["OFF"],
                   scanner_fps(world, cases["ON"]),
                   anchor_channels=PERIMETER_ANCHOR_CHANNELS)
    audit_excl = _audit(world, cases["EXCL"], cases["OFF"],
                        scanner_fps(world, cases["EXCL"]),
                        anchor_channels=None,
                        anchor_exclude=("P_WAF_VULN", "P_TOR"))
    n_anchor = len(audit)
    n_scanner = sum(1 for r in audit if r["kind"] == "FP-scanner")
    n_other_fp = sum(1 for r in audit if r["kind"] == "FP-other")
    n_tp = sum(1 for r in audit if r["kind"] == "TP")
    scanner_share = (n_scanner / n_anchor) if n_anchor else 0.0
    on = arms["ON"]
    off = arms["OFF"]
    # P-R7B amended criterion (prereg-v13.md, D12): scanner FP in the ON
    # arm must not exceed scanner FP in the OFF arm on the same world.
    # The original P-R7 criterion (scanner_fp <= 13) referenced the
    # S=3 baseline of the old range seed 20261131; on 20261132 the
    # baseline is 14. The amendment is disclosed as post-hoc.
    ship = bool(
        on["recall_campaign"] >= 0.80
        and on["recall_campaign_non_lone"] >= 0.95
        and (on["precision_day"] or 0) >= 0.75
        and on["cases_per_day"] <= 8
        and on["scanner_fp"] <= off["scanner_fp"]
        and on["false_benign"] == 0
        and scanner_share <= 0.25)
    result = {
        "range_seed": RANGE_SEED,
        "arms": arms,
        "determinism_on_rebuild_identical": det,
        "anchor_only_audit": audit,
        "anchor_only_summary": {
            "n_anchor_only": n_anchor, "tp": n_tp,
            "fp_scanner": n_scanner, "fp_other": n_other_fp,
            "scanner_share_of_anchor_only": round(scanner_share, 4),
        },
        "excl_anchor_only_summary": {
            "n_anchor_only": len(audit_excl),
            "tp": sum(1 for r in audit_excl if r["kind"] == "TP"),
            "fp_scanner": sum(1 for r in audit_excl if r["kind"] == "FP-scanner"),
            "fp_other": sum(1 for r in audit_excl if r["kind"] == "FP-other"),
        },
        "excl_anchor_only_audit": audit_excl,
        "ship_decision_range_only": "SHIP" if ship else "FAIL",
        "ship_criteria_range": {
            "recall_campaign>=0.80": on["recall_campaign"] >= 0.80,
            "non_lone>=0.95": on["recall_campaign_non_lone"] >= 0.95,
            "precision_day>=0.75": (on["precision_day"] or 0) >= 0.75,
            "cases_per_day<=8": on["cases_per_day"] <= 8,
            "scanner_fp_ON<=OFF": on["scanner_fp"] <= off["scanner_fp"],
            "false_benign==0": on["false_benign"] == 0,
            "anchor_only_scanner_share<=0.25": scanner_share <= 0.25,
        },
    }
    out = Path(__file__).resolve().parent.parent / "R7-results.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True))
    hdr = f"{'arm':<6}{'recall':>8}{'nonlone':>8}{'prec':>7}{'cpd':>6}{'scanFP':>7}{'fb':>4}{'cases':>6}"
    print(hdr)
    for name in ("OFF", "ON", "EXCL"):
        m = arms[name]
        print(f"{name:<6}{m['recall_campaign']:>8.3f}{m['recall_campaign_non_lone']:>8.3f}"
              f"{m['precision_day']:>7.3f}{m['cases_per_day']:>6.2f}{m['scanner_fp']:>7d}"
              f"{m['false_benign']:>4d}{m['cases']:>6d}")
    print(f"anchor-only ON: n={n_anchor} TP={n_tp} FP-scanner={n_scanner} "
          f"FP-other={n_other_fp} scanner_share={scanner_share:.3f}")
    print(f"anchor-only EXCL: n={len(audit_excl)} "
          f"TP={result['excl_anchor_only_summary']['tp']} "
          f"FP-scanner={result['excl_anchor_only_summary']['fp_scanner']} "
          f"FP-other={result['excl_anchor_only_summary']['fp_other']}")
    print(f"determinism ON rebuild identical: {det}")
    print(f"range-only ship decision: {result['ship_decision_range_only']}")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()

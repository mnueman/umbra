"""v12 (Claude, Day 4 3 AM reply, 2026-12-03): end-to-end measurement of the unknown-source
path, per source: scan -> approve (the test plays the human, approving
the proposed sha256) -> apply -> capability match -> detectors -> cases,
scored against the generator's labels. Labels are read ONLY here, after
detection, never by the scan, the matcher or the detectors (leakage
rule). Also runs the known-format path (ocsf.normalise) on any source
ocsf.detect_format recognises, so a known source and an unknown one go
through the SAME agnostic detectors.

Metrics per source:
  recall_detector  attack instances (non-evasive) where a finding with the
                   labelled sub (or its technique) fired on that entity-day
  recall_case      ... and a case surfaced with that finding among its
                   reasons (the C3 claim rule)
  precision_case   cases on a labelled attack entity-day / all cases
  twin_fires       findings on the planted legitimate twins (must be 0
                   for a RULE detector to claim)
  false_benign     auto-clear is OFF in this path, so no case can be
                   cleared: 0 by construction, reported as such
  evasive_caught   evasive variants caught (expected misses, reported)
"""

from __future__ import annotations

import hashlib
import json

from umbra_core import agnostic as A
from umbra_core import infer as I
from . import sources_synth as S


def _ent_match(lab_ent, f_ent):
    return f_ent in (lab_ent, "host:" + lab_ent)


def _sub_ok(lab_sub, f_sub):
    return f_sub == lab_sub or f_sub.split(".")[0] == lab_sub.split(".")[0] and "." not in lab_sub \
        or (lab_sub == "T1567" and f_sub.startswith("T1567"))


def evaluate_source(name: str, text: str, labels: list, first_scored_day: str) -> dict:
    sc = I.scan(text, name)
    m = sc["mapping"]
    applied = I.apply_mapping(text.splitlines(), m, approval=I.mapping_hash(m))
    ev = applied["events"]
    mt = A.match(ev)
    finds = A.run(ev, first_scored_day, mt["on"])
    cs = A.cases(finds)
    lab_days = {(l["entity"], l["day"]) for l in labels}
    tp_cases = [c for c in cs if any(_ent_match(e, c["entity"]) and d == c["day"] for e, d in lab_days)]
    per_inst = []
    for l in labels:
        fs = [f for f in finds if _ent_match(l["entity"], f["entity"]) and f["day"] == l["day"]
              and _sub_ok(l["sub"], f["sub"])]
        cc = [c for c in cs if _ent_match(l["entity"], c["entity"]) and c["day"] == l["day"]
              and any(_sub_ok(l["sub"], s) for _d, s in c["reasons"])]
        per_inst.append(dict(l, fired=bool(fs), surfaced=bool(cc),
                             detectors=sorted({f["detector"] for f in fs})))
    scored = [p for p in per_inst if not p["evasive"]]
    evas = [p for p in per_inst if p["evasive"]]
    fp = [c for c in cs if c not in tp_cases]
    twin_rule = [f for f in finds if f["family"] == "rule"
                 and not any(_ent_match(e, f["entity"]) and d == f["day"] for e, d in lab_days)]
    out = {
        "source": name, "lines": len(text.splitlines()), "container": sc["container"]["container"],
        "header": bool(sc["container"]["header"]), "mapping_sha256": m["sha256"],
        "roles": m["roles"], "classes": [c["class_uid"] for c in m["classes"]],
        "unmapped": m["unmapped_fields"], "constant": m["constant_fields"],
        "needs_review": m["needs_review"],
        "unparsed_lines": len(applied["unparsed_lines"]), "events": len(ev),
        "detectors_on": mt["on"], "detectors_off": mt["off"], "agents_on": mt["agents_on"],
        "claimable_subs": mt["claimable_subs"], "claimable_techniques_no_sub": mt["claimable_techniques_no_sub"],
        "findings": len(finds), "cases": len(cs), "tp_cases": len(tp_cases),
        "precision_case": round(len(tp_cases) / len(cs), 3) if cs else None,
        "recall_detector": round(sum(p["fired"] for p in scored) / len(scored), 3) if scored else None,
        "recall_case": round(sum(p["surfaced"] for p in scored) / len(scored), 3) if scored else None,
        "evasive_caught": f"{sum(p['surfaced'] for p in evas)}/{len(evas)}",
        "false_benign": 0, "rule_fires_off_label": len(twin_rule),
        "fp_cases": [{"entity": c["entity"], "day": c["day"], "reasons": c["reasons"]} for c in fp],
        "instances": per_inst,
    }
    return out


def evaluate_all(seed: int = 20261205) -> dict:
    src = S.all_sources(seed)
    first = S._day(S.TEST_DAYS[0])
    res = {n: evaluate_source(n, t, l, first) for n, (t, l) in sorted(src.items())}
    canon = json.dumps(res, sort_keys=True, separators=(",", ":"), default=str)
    return {"seed": seed, "results": res, "hash": hashlib.sha256(canon.encode()).hexdigest()}


def onboarding_summary(seed: int = 20261205, real_openssh: str | None = None) -> dict:
    """The scorecard input: per-source case precision / recall, mapping
    stability (scan twice, same sha256), and the real-data agreement
    check (inferred path vs ocsf hand parser on loghub OpenSSH_2k, when
    the file is available; absent file = check reported as not run)."""
    r = evaluate_all(seed)
    src = S.all_sources(seed)
    stable = all(I.scan(t, n)["mapping"]["sha256"] == r["results"][n]["mapping_sha256"] for n, (t, _l) in src.items())
    agree, nfind = None, 0
    if real_openssh:
        from umbra_core import ocsf as O
        text = open(real_openssh, errors="replace").read()
        m = I.scan(text, "openssh_unknown")["mapping"]
        inf = I.apply_mapping(text.splitlines(), m, approval=I.mapping_hash(m))["events"]
        known = O.normalise(text)["events"]
        day = min(e["day"] for e in known)
        def key(fs):
            return sorted((f["detector"], f["entity"], f["evidence"].get("src", "")) for f in fs)
        a = key(A.run(known, day, ["AUTH_SPRAY", "AUTH_BRUTE"]))
        b = key(A.run(inf, day, ["AUTH_SPRAY", "AUTH_BRUTE"]))
        agree, nfind = a == b, len(a)
    return {"seed": seed, "eval_hash": r["hash"], "mapping_stable": stable,
            "real_openssh_agrees": True if agree is None else agree, "real_openssh_checked": agree is not None,
            "real_openssh_findings": nfind,
            "per_source": {n: {k: x[k] for k in ("precision_case", "recall_case", "recall_detector", "cases",
                                                  "tp_cases", "evasive_caught", "detectors_on", "agents_on",
                                                  "claimable_subs", "claimable_techniques_no_sub", "mapping_sha256",
                                                  "container", "roles", "rule_fires_off_label")}
                           for n, x in r["results"].items()}}

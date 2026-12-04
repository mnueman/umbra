"""The code and config review pack (PREREG-PLATFORM-P4) on the platform core.

Input: changes (generic JSON, any VCS; see scanner.py), optional SARIF per
change id from any scanner, per-repository language configuration.
Entity: the author, one record per author per day (zeros on quiet days so
the percentile baselines see normal life). Families: SECRET,
CONFIG_WEAKEN, SUPPLY_CHAIN, OBFUSCATION, DANGEROUS_CALL (channel
content), SCANNER (channel scanner), BEHAVIOUR (channel behaviour). Gate:
2 or more families, or a SECRET rule anchor (a live credential committed
is always actionable). Then the platform's shared alert layer.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timezone

from ...core.spec import DetectorSpec, GateSpec, PackSpec, Record, ScoringSpec
from . import sarif as SARIF
from . import scanner as S

PACK_VERSION = "code-0.5.0"   # 0.2.0 (dev seeds): egress and supply vs the author's own baseline; behaviour split context/action; 0.3.0: fresh_evidence (P4C); 0.4.0: Trojan Source anchors alone (P4D); 0.5.0: real-history benign classes (REAL-CODE-2)
MIN_HISTORY_DAYS = 5          # behaviour baselines need this many active days
MASS_DELETE_MIN = 500         # lines, and 10x the author's p90 daily deletions
ODD_HOUR_WINDOW = 2           # hours either side of any hour seen before
FAMILIES = ("SECRET", "CONFIG_WEAKEN", "SUPPLY_CHAIN", "OBFUSCATION", "DANGEROUS_CALL")
# Ordinary application code makes network calls; only a change ABOVE the
# author's own normal counts (novelty). Exec / spawn / unsafe deserialise
# are counted on their own.
EGRESS = "danger.network_egress_added"
# Touching a CI file is WHERE someone worked, not supply-chain evidence (the
# risky CI content, e.g. curl | bash, is supply.ci_risky_construct).
LOCATION_ONLY = ("supply.ci_pipeline_edit",)
# Trojan Source (CVE-2021-42574): bidi control characters in source are
# almost never legitimate; counted once, in their own anchor family (P4D).
BIDI = "obf.bidi_control_chars"
# REAL-CODE-2 F1: supply-chain signals that make a lockfile-only change meaningful
SUPPLY_COMPANIONS = frozenset({"supply.registry_source_changed", "supply.install_hook_added",
                               "supply.dependency_from_vcs_or_url", "supply.build_script_file_added"})
# Folders every developer touches are never a "new area" for anyone.
SHARED_AREAS = ("docs", "doc", "tests", "test", "spec", "vendor", "third_party", ".github", ".gitlab",
                ".circleci", "ci", "examples")


def _hour(ts: str) -> tuple:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    return dt.date().isoformat(), dt.hour


def assemble(changes: list, base_date: str, *, languages: dict | None = None, sarif: dict | None = None,
             train_days: int = 30, n_days: int = 60, extra_profiles=None) -> dict:
    """changes -> world. languages: {repo: [language, ...]} selects profiles
    per repository (None = every shipped profile); sarif: {change_id:
    SARIF document} from any scanner."""
    from ...core.sanitize import sanitize_changes
    san = {}
    changes = sanitize_changes(changes, san)     # v1.0: malformed commits never crash a run (counted)
    b0 = date.fromisoformat(base_date)
    all_prof = S.load_profiles(extra_dir=extra_profiles)
    prof_for = {}
    acc = defaultdict(lambda: defaultdict(float))
    hits_of = {}
    authors = set()
    hist = defaultdict(lambda: {"days": set(), "areas": set(), "hours": set(), "dels": []})
    for ch in sorted(changes, key=lambda c: (c["time"], c["id"])):
        day_iso, hr = _hour(ch["time"])
        d = (date.fromisoformat(day_iso) - b0).days
        if not 0 <= d < n_days:
            continue
        a, repo = ch["author"], ch.get("repo", "")
        authors.add(a)
        if repo not in prof_for:
            langs = (languages or {}).get(repo)
            prof_for[repo] = all_prof if langs is None else {k: v for k, v in all_prof.items() if k in langs}
        hits = S.scan_change(ch, prof_for[repo])
        if sarif and ch["id"] in sarif:
            touched = {f.get("path", "") for f in ch.get("files", [])}
            for r in SARIF.parse(sarif[ch["id"]]):
                if r["path"] in touched:
                    hits.append({"signal": f"sarif:{r['tool']}:{r['rule']}", "family": "SCANNER",
                                 "path": r["path"], "line": r["message"]})
        hits_of[ch["id"]] = hits
        f = acc[(a, d)]
        for fam in FAMILIES + ("SCANNER",):
            f[fam] += len({h["signal"] for h in hits if h["family"] == fam and h["signal"] != EGRESS
                           and h["signal"] not in LOCATION_ONLY and h["signal"] != BIDI})
        f["BIDI"] += len({h["path"] for h in hits if h["signal"] == BIDI})
        f["EGRESS"] += len({h["path"] for h in hits if h["signal"] == EGRESS})
        f["BEHAV_RULE"] += len({h["signal"] for h in hits if h["family"] == "BEHAVIOUR"})
        # REAL-CODE-2 F1: a lockfile change without its manifest is a routine
        # refresh unless the same change also adds a registry / source /
        # install-hook signal; F3: a governance-file edit is context unless
        # another action signal accompanies it
        sigs = {h["signal"] for h in hits}
        if "supply.lockfile_without_manifest" in sigs and not sigs & SUPPLY_COMPANIONS:
            f["SUPPLY_CHAIN"] -= 1
        if "behav.governance_file_change" in sigs and not (
                {h["signal"] for h in hits if h["family"] == "BEHAVIOUR"} - {"behav.governance_file_change"}):
            f["BEHAV_RULE"] -= 1
        h = hist[a]
        areas = {f"{repo}/{x.get('path', '').split('/')[0]}" for x in ch.get("files", [])
                 if "/" in x.get("path", "") and x.get("path", "").split("/")[0].lower() not in SHARED_AREAS}
        if len(h["days"]) >= MIN_HISTORY_DAYS:
            f["new_area"] += len(areas - h["areas"])
            if not any(abs(hr - x) <= ODD_HOUR_WINDOW or abs(hr - x) >= 24 - ODD_HOUR_WINDOW for x in h["hours"]):
                f["odd_hour"] += 1
        f["deleted"] += sum(len(x.get("removed", []) or []) for x in ch.get("files", []))
        f["forced"] += int(bool(ch.get("forced")))
        f["binary_added"] += sum(1 for x in ch.get("files", []) if x.get("binary") and x.get("status") == "added")
        h["areas"] |= areas
        h["hours"].add(hr)
        if d not in h["days"]:
            h["days"].add(d)
    # mass deletion against the author's own earlier days
    dels_by = defaultdict(dict)
    for (a, d), f in acc.items():
        dels_by[a][d] = f["deleted"]
    for (a, d), f in acc.items():
        prior = sorted(v for x, v in dels_by[a].items() if x < d)
        p90 = prior[int(0.9 * (len(prior) - 1))] if len(prior) >= MIN_HISTORY_DAYS else None
        f["mass_delete"] = int(p90 is not None and f["deleted"] >= max(MASS_DELETE_MIN, 10 * max(1, p90)))
    recs = [Record(key=f"author:{a}", kind="author", day=d, f=dict(acc.get((a, d), {})))
            for a in sorted(authors) for d in range(n_days)]
    recs.sort(key=lambda r: (r.day, r.key))
    return {"records": recs, "train_days": train_days, "n_days": n_days, "hits": hits_of,
            "profiles_sha256": S.profiles_sha256(all_prof), "input_report": san}


def _det(id_, family, channel, key, label, weight=1.5, novelty=False):
    return DetectorSpec(id=id_, family=family, channel=channel,
                        raw=lambda r, c, _k=key: float(r.f.get(_k, 0)),
                        label=lambda r, c, _l=label: _l, kinds=("author",), weight=weight, novelty=novelty)


DETECTORS = (
    _det("C_SECRET", "SECRET", "content", "SECRET", "secret_committed", weight=2.5),
    _det("C_CONFIG", "CONFIG_WEAKEN", "content", "CONFIG_WEAKEN", "config_weakened"),
    _det("C_SUPPLY", "SUPPLY_CHAIN", "content", "SUPPLY_CHAIN", "supply_chain_change", weight=2.5,
         novelty=True),   # an anchor family: weighted to clear t_surface alone, like C_SECRET
    _det("C_OBF", "OBFUSCATION", "content", "OBFUSCATION", "obfuscated_content"),
    _det("C_BIDI", "TROJAN_SOURCE", "content", "BIDI", "trojan_source_bidi", weight=2.5),
    _det("C_DANGER", "DANGEROUS_CALL", "content", "DANGEROUS_CALL", "dangerous_call_added"),
    _det("C_EGRESS", "EGRESS", "content", "EGRESS", "network_egress_added", weight=1.0, novelty=True),
    _det("S_SARIF", "SCANNER", "scanner", "SCANNER", "scanner_finding"),
    # behaviour, two independent kinds of evidence: CONTEXT (where and when
    # the author worked, against their own history) and ACTION (what the
    # change did to the repository)
    _det("B_NEW_AREA", "BEHAV_CONTEXT", "behaviour", "new_area", "unusual_code_area"),
    _det("B_ODD_HOUR", "BEHAV_CONTEXT", "behaviour", "odd_hour", "unusual_hour"),
    _det("B_RULE", "BEHAV_ACTION", "behaviour", "BEHAV_RULE", "risky_repo_change", novelty=True),
    _det("B_MASS_DELETE", "BEHAV_ACTION", "behaviour", "mass_delete", "mass_deletion"),
    _det("B_FORCED", "BEHAV_ACTION", "behaviour", "forced", "history_rewrite"),
    _det("B_BINARY", "BEHAV_ACTION", "behaviour", "binary_added", "binary_added"),
)


def verdict(case: dict, world: dict) -> dict:
    """Code verdict: "page" for a committed secret, or dangerous calls with
    obfuscation (a backdoor shape); "ticket" otherwise. Nothing is closed by
    code."""
    fams = set(case["families"])
    if "SECRET" in fams or {"DANGEROUS_CALL", "OBFUSCATION"} <= fams:
        return {"verdict": "suspicious", "reason": "page", "severity": "page"}
    return {"verdict": "suspicious", "reason": "ticket", "severity": "ticket"}


def pack() -> PackSpec:
    return PackSpec(
        id="code", version=PACK_VERSION, detectors=DETECTORS,
        gate=GateSpec(t_surface=20.0, min_channels=1, channel_min_pct=0.95, min_families=2,
                      rule_anchor=True, anchor_family="SECRET",
                      # a committed credential, or supply-chain signals beyond anything the
                      # fleet did in training, is actionable on its own (PREREG-PLATFORM-P4 gate)
                      anchor_families=("SUPPLY_CHAIN", "TROJAN_SOURCE"), anchor_waives_families=True,
                      fresh_evidence=True),   # P4C: stale evidence cannot resurface a case alone
        scoring=ScoringSpec(daily_budget=8), context=lambda w: {},
        group_of=lambda label: "Code review", verdict=verdict, entity_kinds=("author",))

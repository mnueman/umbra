"""Harness half of impair: synthetic world builders, twin tests and
measurement for the impair detection content. The detection content itself
(variants, frozen patterns, match functions) lives in umbra_core.impair and is
re-exported here so existing harness imports keep working."""
from umbra_core import impair as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})


def twin_rows() -> list[tuple]:
    return [(sub, i, cmd) for sub in sorted(IMPAIR_TWINS)
            for i, cmd in enumerate(IMPAIR_TWINS[sub])]


def _shape(rec, cmdline: str, sub: str, vid: str, bundle: bool = True):
    """Variant day. With bundle=True: the SAME fixed corroboration bundle
    v9 uses (discovery +45, categories += discovery/exec, powershell +8,
    first-seen api), deterministic, no draws. bundle=False is the
    ablation arm: only the command line and process change."""
    rec.known_bad = True
    rec.attack_type = "imp_" + sub.replace(".", "_") + ":" + vid
    rec.process = cmdline.split()[0]
    rec.cmdline = cmdline
    if bundle:
        rec.discovery_queries += 45
        rec.categories = list(rec.categories) + ["discovery", "exec"]
        rec.powershell += 8
        if not rec.new_api:
            rec.new_api = True
            rec.api_name = "ec2:RunInstances"


def impair_world(cfg, bundle: bool = True):
    """Depth world for Impair Defenses. One variant day per variant on a
    clean entity (>= 8 days from that entity's other planted days), then
    one benign twin day per twin on a further clean entity. Fixed draw
    order: one shuffle, one day draw per variant row, one per twin row."""
    from .generate import COLLECTOR_OUTAGE_DAY, generate
    dcfg = replace(cfg, seed=cfg.seed + IMPAIR_SEED_OFFSET)
    _ents, records, registries = generate(dcfg)
    bad_users = {r.user_id for r in records if r.known_bad}
    clean = sorted({r.user_id for r in records} - bad_users)
    rng = random.Random(dcfg.seed ^ IMPAIR_SALT)
    order = list(clean)
    rng.shuffle(order)
    by_key = {(r.user_id, r.day): r for r in records}
    used: dict = {}
    injected, twins = [], []

    def _pick(i, d):
        for j in range(len(order)):
            cand = order[(i + j) % len(order)]
            if (cand, d) in by_key and all(abs(d - x) >= 8 for x in used.get(cand, [])):
                return cand
        return None

    rows = variant_rows()
    for i, (sub, vid, cmd, tag) in enumerate(rows):
        d = rng.randint(32, 58)
        if d == COLLECTOR_OUTAGE_DAY:
            d += 1
        u = _pick(i, d)
        if u is None:
            continue
        _shape(by_key[(u, d)], cmd, sub, vid, bundle=bundle)
        used.setdefault(u, []).append(d)
        injected.append((u, d, sub, vid, tag))
    base = len(rows)
    for k, (sub, ti, cmd) in enumerate(twin_rows()):
        d = rng.randint(32, 58)
        if d == COLLECTOR_OUTAGE_DAY:
            d += 1
        u = _pick(base + k, d)
        if u is None:
            continue
        r = by_key[(u, d)]
        r.process = cmd.split()[0]
        r.cmdline = cmd
        used.setdefault(u, []).append(d)
        twins.append((u, d, sub, ti))
    return records, registries, sorted(injected), sorted(twins), dcfg


def twin_test(worlds: list, planted: list) -> dict:
    out = {}
    for name, records in worlds:
        out[name] = sum(1 for r in records if not r.known_bad and impair_subs(r))
    per_sub = {s: sum(1 for t in planted if t[2] == s) for s in IMPAIR_SUBS}
    return {"benign_fires": out, "pass": all(v == 0 for v in out.values()),
            "planted_twins": len(planted), "planted_per_sub": per_sub,
            "non_vacuous": all(v >= 1 for v in per_sub.values()),
            "benign_days_checked": {n: sum(1 for r in rs if not r.known_bad)
                                    for n, rs in worlds}}


def cross_fire(records) -> dict:
    """Do the v9 exec/cred rules or the lsass tool rule fire on impair
    variant days? Reported so a pair is never double-claimed silently."""
    from .exec_cred import cred_subs, exec_subs
    hits = {}
    for r in records:
        if r.attack_type.startswith("imp_"):
            other = exec_subs(r) + cred_subs(r)
            if other:
                hits[r.attack_type] = other
    return hits


def measure(cfg, bundle: bool = True, worlds=None) -> dict:
    """Run the impair world through the shipped endpoint pipeline and
    apply the R2 claim rule. `worlds` (scored, holdouts, range) can be
    passed in to avoid regenerating them."""
    from .exec_cred import twin_worlds
    from .validate import backtest, score_all
    records, registries, injected, planted, dcfg = impair_world(cfg, bundle)
    run = score_all(records, registries, dcfg)
    bt = backtest(run, records, dcfg)
    fbk = run["findings_by_key"]
    case_at = {}
    for c in run["cases"]:
        case_at.setdefault((c.user_id, c.day), []).append(c)
    per_variant = []
    for (u, d, sub, vid, tag) in injected:
        fired = any(f.detector_id == "rule_impair_defense" and f.sub_technique == sub
                    for f in fbk.get((u, d), []))
        surfaced = c3 = False
        for k in range(3):
            for c in case_at.get((u, d + k), []):
                surfaced = True
                if any(f.detector_id == "rule_impair_defense" and f.sub_technique == sub
                       for f in (list(c.window) + list(c.findings))):
                    c3 = True
        per_variant.append({"user": u, "day": d, "sub": sub, "variant": vid,
                            "tag": tag, "fired": fired, "surfaced": surfaced,
                            "c3": c3})
    if worlds is None:
        worlds = twin_worlds(cfg)
    twins = twin_test(worlds + [("impair_depth", records)], planted)
    per_sub = {}
    for sub in IMPAIR_SUBS:
        vs = [v for v in per_variant if v["sub"] == sub]
        row = {"tactic": "Impair Defenses", "variants": len(vs),
               "fired": sum(v["fired"] for v in vs),
               "surfaced": sum(v["surfaced"] for v in vs),
               "c3": sum(v["c3"] for v in vs),
               "twins": twins["planted_per_sub"][sub],
               "tags": sorted({v["tag"] for v in vs if v["tag"]})}
        row["claimed"] = bool(row["fired"] >= 1 and row["c3"] >= 1
                              and twins["pass"] and row["twins"] >= 1)
        per_sub[sub] = row
    return {
        "impair_seed": dcfg.seed, "bundle": bundle,
        "variants_defined": len(variant_rows()), "variants_injected": len(per_variant),
        "variant_fired": sum(v["fired"] for v in per_variant),
        "variant_surfaced": sum(v["surfaced"] for v in per_variant),
        "variant_c3": sum(v["c3"] for v in per_variant),
        "per_variant": per_variant, "per_sub": per_sub,
        "claims": sorted(s for s, v in per_sub.items() if v["claimed"]),
        "twin_test": twins, "cross_fire": cross_fire(records),
        "backtest": {k: bt[k] for k in ("cases", "cases_per_day", "precision_day",
                                         "recall_entity", "recall_day", "false_benign")},
        "claim_rule": ("fired>=1 AND C3 surfaced>=1 (lag<=2, rule_impair_defense finding "
                       "for the sub in the case) AND 0 benign fires in all 6 worlds "
                       "AND planted twins>=1"),
    }


# Evasion variants (R2 adversarial table): (id, cmdline, should_fire)
EVASION_CASES = [
    ("wevtutil_caret", "wevtutil.exe s^l Secu^rity /e:fa^lse", True),
    ("wevtutil_long_flag", "wevtutil sl Security /enabled:false", True),
    ("auditpol_disable_success", "auditpol /set /category:\"Logon/Logoff\" /success:disable", True),
    ("certutil_root_managed_path", "certutil -addstore root C:\\Windows\\Temp\\..\\..\\corp\\ca.cer", True),
    ("certutil_root_share_staged", "certutil -addstore root \\\\attacker-share\\x\\ca.cer", False),
    ("auditctl_disable_spaced", "auditctl -e0", True),
    ("auditd_kill_signal", "kill -9 $(pidof auditd)", True),  # v10 hardening
    ("cloudtrail_via_sdk", "python3 -c import boto3;boto3.client('cloudtrail').stop_logging(Name='t')", True),  # v10 hardening
    ("powershell_eventlog_disabled", "powershell -c Set-Service EventLog -StartupType Disabled", True),
    ("auditd_chkconfig_off", "chkconfig auditd off", True),
    ("rm_logs_long_flags", "rm --force /var/log/auth.log", True),  # v10 hardening
    ("rm_logs_split_flags", "rm -r -f /var/log/audit", True),
    ("auditd_pkill", "pkill -STOP auditd", True),
]


def evasion_table() -> dict:
    rows = []
    for vid, cmd, expect in EVASION_CASES:
        got = bool(impair_variant(cmd))
        rows.append({"variant": vid, "expected_fire": expect, "fires": got,
                     "ok": got == expect})
    return {"rows": rows, "evades": [r["variant"] for r in rows if not r["fires"]],
            "all_as_expected": all(r["ok"] for r in rows)}

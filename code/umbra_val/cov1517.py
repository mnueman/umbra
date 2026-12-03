"""Harness half of cov1517: synthetic world builders, twin tests and
measurement for the cov1517 detection content. The detection content itself
(variants, frozen patterns, match functions) lives in umbra_core.cov1517 and is
re-exported here so existing harness imports keep working."""
from umbra_core import cov1517 as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})


def twin_rows() -> list[tuple]:
    rows = []
    for sub in sorted(COV_AUTH_TWINS):
        for tid, val in sorted(COV_AUTH_TWINS[sub]):
            rows.append((sub, tid, ("auth", val)))
    for sub in sorted(COV_SPOOF_TWINS):
        for tid, proc, parent in sorted(COV_SPOOF_TWINS[sub]):
            rows.append((sub, tid, ("spoof", proc, parent)))
    for sub in sorted(COV_TCC_TWINS):
        for tid, proc in sorted(COV_TCC_TWINS[sub]):
            rows.append((sub, tid, ("tcc", proc)))
    for sub in sorted(COV_SSH_TWINS):
        for tid, count in sorted(COV_SSH_TWINS[sub]):
            rows.append((sub, tid, ("ssh", count)))
    for sub in sorted(COV_WEBSHELL_TWINS):
        for tid, proc, ps_add, spike in sorted(COV_WEBSHELL_TWINS[sub]):
            rows.append((sub, tid, ("webshell", proc, ps_add, spike)))
    return rows


def _bundle(rec):
    """The fixed corroboration bundle v9/impair use on variant days."""
    rec.discovery_queries += 45
    rec.categories = list(rec.categories) + ["discovery", "exec"]
    rec.powershell += 8
    if not rec.new_api:
        rec.new_api = True
        rec.api_name = "ec2:RunInstances"


def _shape(rec, sub: str, vid: str, shape):
    rec.known_bad = True
    rec.attack_type = "cov_" + sub.replace(".", "_") + ":" + vid
    rec.approved_tool = False
    rec.change_ticket = False
    rec.benign_change = ""
    kind = shape[0]
    if kind == "auth":
        rec.auth_dll_load = shape[1]
    elif kind == "spoof":
        rec.process = shape[1]
        rec.parent_process = shape[2]
        rec.cmdline = f"{shape[1]} --user {rec.user_id}"
    elif kind == "tcc":
        rec.process = shape[1]
        rec.tcc_modify = True
    elif kind == "ssh":
        rec.authorized_keys_write = shape[1]
    elif kind == "webshell":
        rec.process = shape[1]
        rec.powershell += 60
        rec.file_mods = rec.file_mods * 15 + 2000
    _bundle(rec)


def _shape_twin(rec, sub: str, tid: str, shape):
    kind = shape[0]
    if kind == "auth":
        rec.auth_dll_load = shape[1]
        rec.approved_tool = True
        rec.change_ticket = True
        rec.benign_change = "change_ticket"
    elif kind == "spoof":
        rec.process = shape[1]
        rec.parent_process = shape[2]
        rec.cmdline = f"{shape[1]} --user {rec.user_id}"
    elif kind == "tcc":
        rec.process = shape[1]
        rec.tcc_modify = True
        rec.approved_tool = True
        rec.change_ticket = True
        rec.benign_change = "change_ticket"
    elif kind == "ssh":
        rec.authorized_keys_write = shape[1]
        rec.approved_tool = True
        rec.change_ticket = True
        rec.benign_change = "change_ticket"
    elif kind == "webshell":
        _proc, ps_add, spike = shape[1], shape[2], shape[3]
        rec.process = _proc
        rec.powershell += ps_add
        if spike:
            rec.file_mods = rec.file_mods * 15 + 2000


def cov_world(cfg):
    """Depth world for ranks 15-17. One variant day per variant on a
    clean entity (>= 8 days from that entity's other planted days),
    then one benign twin day per twin on a further clean entity. Fixed
    draw order: one shuffle, one day draw per variant row, one per
    twin row."""
    from .generate import COLLECTOR_OUTAGE_DAY, generate
    dcfg = replace(cfg, seed=cfg.seed + COV_SEED_OFFSET)
    _ents, records, registries = generate(dcfg)
    bad_users = {r.user_id for r in records if r.known_bad}
    clean = sorted({r.user_id for r in records} - bad_users)
    rng = random.Random(dcfg.seed ^ COV_SALT)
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
    for i, (sub, vid, shape, tag) in enumerate(rows):
        d = rng.randint(32, 58)
        if d == COLLECTOR_OUTAGE_DAY:
            d += 1
        u = _pick(i, d)
        if u is None:
            continue
        _shape(by_key[(u, d)], sub, vid, shape)
        used.setdefault(u, []).append(d)
        injected.append((u, d, sub, vid, tag))
    base = len(rows)
    for k, (sub, tid, shape) in enumerate(twin_rows()):
        d = rng.randint(32, 58)
        if d == COLLECTOR_OUTAGE_DAY:
            d += 1
        u = _pick(base + k, d)
        if u is None:
            continue
        _shape_twin(by_key[(u, d)], sub, tid, shape)
        used.setdefault(u, []).append(d)
        twins.append((u, d, sub, tid))
    return records, registries, sorted(injected), sorted(twins), dcfg


def twin_test(worlds: list, planted: list) -> dict:
    out = {}
    for name, records in worlds:
        n = 0
        for r in records:
            if not r.known_bad:
                for det in ("rule_cov_auth_dll", "rule_cov_parent_spoof",
                            "rule_cov_tcc", "rule_cov_ssh_keys",
                            "rule_cov_webshell"):
                    if cov_subs(r, det):
                        n += 1
                        break
        out[name] = n
    per_sub = {s: sum(1 for t in planted if t[2] == s) for s in COV_SUBS}
    return {"benign_fires": out, "pass": all(v == 0 for v in out.values()),
            "planted_twins": len(planted), "planted_per_sub": per_sub,
            "non_vacuous": all(v >= 1 for v in per_sub.values()),
            "benign_days_checked": {n: sum(1 for r in rs if not r.known_bad)
                                    for n, rs in worlds}}


def cross_fire(records) -> dict:
    """Do any non-cov RULE detectors fire on cov variant days? Reported
    so a pair is never double-claimed silently. Mirrors impair."""
    from .exec_cred import cred_subs, exec_subs
    from .impair import impair_subs
    hits = {}
    for r in records:
        if r.attack_type.startswith("cov_"):
            other = exec_subs(r) + cred_subs(r) + impair_subs(r)
            if other:
                hits[r.attack_type] = other
    return hits


def measure(cfg, worlds=None) -> dict:
    """Run the cov world through the shipped endpoint pipeline and
    apply the P-COV claim rule (fired >= 1 AND C3 surfaced >= 1 within
    lag 2 with this detector's finding for the sub in the case AND 0
    benign fires on all worlds AND planted twins >= 1)."""
    from .exec_cred import twin_worlds
    from .validate import backtest, score_all
    records, registries, injected, planted, dcfg = cov_world(cfg)
    run = score_all(records, registries, dcfg)
    bt = backtest(run, records, dcfg)
    fbk = run["findings_by_key"]
    case_at = {}
    for c in run["cases"]:
        case_at.setdefault((c.user_id, c.day), []).append(c)
    per_variant = []
    for (u, d, sub, vid, tag) in injected:
        det = COV_DETECTOR_OF[sub]
        fired = any(f.detector_id == det and f.sub_technique == sub
                    for f in fbk.get((u, d), []))
        surfaced = c3 = False
        for k in range(3):
            for c in case_at.get((u, d + k), []):
                surfaced = True
                if any(f.detector_id == det and f.sub_technique == sub
                       for f in (list(c.window) + list(c.findings))):
                    c3 = True
        per_variant.append({"user": u, "day": d, "sub": sub, "variant": vid,
                            "tag": tag, "fired": fired, "surfaced": surfaced,
                            "c3": c3})
    if worlds is None:
        worlds = twin_worlds(cfg)
    twins = twin_test(worlds + [("cov_depth", records)], planted)
    per_sub = {}
    for sub in COV_SUBS:
        vs = [v for v in per_variant if v["sub"] == sub]
        row = {"tactic": TACTIC_OF_COV[sub], "variants": len(vs),
               "fired": sum(v["fired"] for v in vs),
               "surfaced": sum(v["surfaced"] for v in vs),
               "c3": sum(v["c3"] for v in vs),
               "twins": twins["planted_per_sub"][sub],
               "tags": sorted({v["tag"] for v in vs if v["tag"]})}
        row["claimed"] = bool(row["fired"] >= 1 and row["c3"] >= 1
                              and twins["pass"] and row["twins"] >= 1)
        per_sub[sub] = row
    return {
        "cov_seed": dcfg.seed,
        "variants_defined": len(variant_rows()), "variants_injected": len(per_variant),
        "variant_fired": sum(v["fired"] for v in per_variant),
        "variant_surfaced": sum(v["surfaced"] for v in per_variant),
        "variant_c3": sum(v["c3"] for v in per_variant),
        "per_variant": per_variant, "per_sub": per_sub,
        "claims": sorted(s for s, v in per_sub.items() if v["claimed"]),
        "twin_test": twins, "cross_fire": cross_fire(records),
        "backtest": {k: bt[k] for k in ("cases", "cases_per_day", "precision_day",
                                         "recall_entity", "recall_day", "false_benign")},
        "claim_rule": ("fired>=1 AND C3 surfaced>=1 (lag<=2, cov detector finding "
                       "for the sub in the case) AND 0 benign fires in all 6 worlds "
                       "AND planted twins>=1"),
    }

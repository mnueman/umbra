"""Harness half of exec_cred: synthetic world builders, twin tests and
measurement for the exec_cred detection content. The detection content itself
(variants, frozen patterns, match functions) lives in umbra_core.exec_cred and is
re-exported here so existing harness imports keep working."""
from umbra_core import exec_cred as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})


def _shape(rec, cmdline: str, sub: str, vid: str):
    """Variant day: the cmdline/process plus the SAME fixed corroboration
    bundle the v5 coverage days carry (generate._cov_shape): discovery
    +45, categories += discovery/exec, powershell +8, a first-seen api.
    Deterministic, no draws. The bundle is what makes a variant day a
    realistic multi-step day (an operator runs recon around the action);
    it is identical for every sub so no sub gets easier evidence."""
    rec.known_bad = True
    rec.attack_type = "dep_" + sub.replace(".", "_") + ":" + vid
    rec.process = cmdline.split()[0]
    rec.cmdline = cmdline
    rec.discovery_queries += 45
    rec.categories = list(rec.categories) + ["discovery", "exec"]
    rec.powershell += 8
    if not rec.new_api:
        rec.new_api = True
        rec.api_name = "ec2:RunInstances"
    if sub in CRED_SUBS:
        rec.categories = list(rec.categories) + ["cred_access"]


def depth_world(cfg):
    """Generate the depth world and inject one day per VARIANT into clean
    entities. Returns (records, registries, injected) where injected is a
    sorted list of (user, day, sub, variant_id, tag)."""
    from .generate import COLLECTOR_OUTAGE_DAY, generate
    dcfg = replace(cfg, seed=cfg.seed + DEPTH_SEED_OFFSET)
    _ents, records, registries = generate(dcfg)
    bad_users = {r.user_id for r in records if r.known_bad}
    clean = sorted({r.user_id for r in records} - bad_users)
    rows = variant_rows()
    rng = random.Random(dcfg.seed ^ DEPTH_SALT)
    # One variant per clean entity while they last; then reuse entities
    # with a >= 8-day gap (beyond the 7-day risk window) so two variant
    # days never share a risk window. Fixed draw order: one shuffle of
    # the clean list, then one day draw per variant row.
    order = list(clean)
    rng.shuffle(order)
    by_key = {(r.user_id, r.day): r for r in records}
    used_days: dict = {}
    injected = []
    for i, (sub, vid, cmd, tag) in enumerate(rows):
        # Draw the day once per variant (fixed draw count), then walk the
        # entity order from i until an entity has that day free (record
        # exists: late joiners have no early days) and >= 8 days from
        # its other variant days. Deterministic; no extra draws.
        d = rng.randint(32, 58)
        if d == COLLECTOR_OUTAGE_DAY:
            d += 1
        u = None
        for j in range(len(order)):
            cand = order[(i + j) % len(order)]
            if (cand, d) in by_key and all(abs(d - x) >= 8 for x in used_days.get(cand, [])):
                u = cand
                break
        if u is None:
            continue  # no entity free on that day: reported as not injected
        _shape(by_key[(u, d)], cmd, sub, vid)
        used_days.setdefault(u, []).append(d)
        injected.append((u, d, sub, vid, tag))
    return records, registries, sorted(injected), dcfg


def _fires(findings_by_key, key, det_ids, sub=None) -> bool:
    for f in findings_by_key.get(key, []):
        if f.detector_id in det_ids and (sub is None or f.sub_technique == sub):
            return True
    return False


def twin_test(worlds: list) -> dict:
    """Benign fires of the two new detectors per world. worlds is a list
    of (name, records). Both detectors are RULEs (pct = 1.0 iff the
    cmdline matches a variant regex, else 0.0, and 1.0 >= MIN_PCT), so a
    benign record fires the detector exactly when exec_subs/cred_subs is
    non-empty: testing the rule on every benign record is the same
    measurement as scoring it, without re-running five pipelines.
    Pass = 0 benign fires in every world."""
    out = {}
    for name, records in worlds:
        out[name] = sum(1 for r in records
                        if not r.known_bad and (exec_subs(r) or cred_subs(r)))
    return {"benign_fires": out, "pass": all(v == 0 for v in out.values()),
            "benign_days_checked": {name: sum(1 for r in recs if not r.known_bad)
                                    for name, recs in worlds}}


def twin_worlds(cfg) -> list:
    """(name, records) for the scored world, the 3 holdouts and the range
    world, regenerated from their frozen seeds (generation is pure)."""
    from .generate import generate
    from .seed_robustness import HOLDOUT_SEEDS
    out = []
    for name, seed in ([("scored", cfg.seed)]
                       + [(f"holdout_{s}", s) for s in HOLDOUT_SEEDS]
                       + [("range", cfg.range_seed)]):
        _e, recs, _r = generate(replace(cfg, seed=seed))
        out.append((name, recs))
    return out


def measure(cfg) -> dict:
    """Run the depth world through the shipped endpoint pipeline and apply
    the claim rule (module docstring)."""
    from .validate import backtest, score_all
    records, registries, injected, dcfg = depth_world(cfg)
    run = score_all(records, registries, dcfg)
    bt = backtest(run, records, dcfg)
    fbk = run["findings_by_key"]
    surfaced = {(c.user_id, c.day) for c in run["cases"]}
    # a variant "surfaces" if a case for that entity opens on the variant
    # day or within the next 2 days (queue wait), same as recall lag2.
    surfaced_lag = {(u, d - k) for (u, d) in surfaced for k in range(3)}
    det_of = {s: "rule_interp_exec" for s in EXEC_SUBS}
    det_of.update({s: "rule_cred_dump" for s in CRED_SUBS})
    per_variant = []
    for (u, d, sub, vid, tag) in injected:
        fired = _fires(fbk, (u, d), {det_of[sub]}, sub)
        per_variant.append({"user": u, "day": d, "sub": sub, "variant": vid,
                            "tag": tag, "fired": fired,
                            "surfaced": (u, d) in surfaced_lag})
    twins = twin_test(twin_worlds(cfg) + [("depth", records)])
    per_sub = {}
    for sub in DEPTH_SUBS:
        vs = [v for v in per_variant if v["sub"] == sub]
        per_sub[sub] = {
            "tactic": TACTIC_OF_DEPTH[sub], "variants": len(vs),
            "fired": sum(v["fired"] for v in vs),
            "surfaced": sum(v["surfaced"] for v in vs),
            "tags": sorted({v["tag"] for v in vs if v["tag"]}),
        }
        per_sub[sub]["claimed"] = bool(per_sub[sub]["fired"] >= 1
                                       and per_sub[sub]["surfaced"] >= 1
                                       and twins["pass"])
    claims = sorted(s for s, v in per_sub.items() if v["claimed"])
    n_var = len(per_variant)
    return {
        "depth_seed": dcfg.seed, "variants_defined": len(variant_rows()),
        "variants_injected": n_var,
        "variant_fired": sum(v["fired"] for v in per_variant),
        "variant_surfaced": sum(v["surfaced"] for v in per_variant),
        "per_variant": per_variant, "per_sub": per_sub, "claims": claims,
        "twin_test": twins,
        "backtest": {k: bt[k] for k in ("cases", "cases_per_day", "precision_day",
                                         "recall_entity", "recall_day", "false_benign")},
        "claim_rule": "fired>=1 AND surfaced>=1 (lag<=2) AND twin test 0 benign fires in every world",
    }

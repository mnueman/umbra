def depth4_world(cfg, tactic: str, bundle: bool = True, drop: frozenset = frozenset()):
    """The depth4 world for ONE tactic (seed offset DEPTH4_SEED_OFFSET +
    10 x the tactic's index in sorted order). One variant day per variant
    of that tactic (subs in `drop` excluded) on a clean entity, then one
    twin day per twin (dropped subs' twins included: the twin test must
    still see them). Fixed draw order: one shuffle, one day draw per
    variant row, one per twin row.

    v14 trial-1 finding: a single world for all four tactics could not
    place 139 variants and 111 twins on ~35 clean entities with the 8-day
    spacing (87 variants and 4 twins were placed, silently). One world per
    tactic fits, and any row that cannot be placed now raises."""
    from .generate import COLLECTOR_OUTAGE_DAY, generate
    k = sorted(TACTIC_TABLES).index(tactic)
    dcfg = replace(cfg, seed=cfg.seed + DEPTH4_SEED_OFFSET + 10 * k)
    _ents, records, registries = generate(dcfg)
    bad_users = {r.user_id for r in records if r.known_bad}
    clean = sorted({r.user_id for r in records} - bad_users)
    rng = random.Random(dcfg.seed ^ DEPTH4_SALT)
    order = list(clean)
    rng.shuffle(order)
    by_key = {(r.user_id, r.day): r for r in records}
    used: dict = {}
    injected, twins, unplaced = [], [], []

    def _pick(i, d):
        for j in range(len(order)):
            cand = order[(i + j) % len(order)]
            if (cand, d) in by_key and all(abs(d - x) >= 8 for x in used.get(cand, [])):
                return cand
        return None

    def _day():
        d = rng.randint(32, 58)
        return d + 1 if d == COLLECTOR_OUTAGE_DAY else d

    rows = [r for r in variant_rows() if r[0] == tactic]
    for i, (_t, sub, vid, cmd, tag) in enumerate(rows):
        d = _day()
        if sub in drop:
            continue           # the draw is still made: positions of others do not move
        u = _pick(i, d)
        if u is None:
            unplaced.append(("variant", sub, vid, d))
            continue
        _shape(by_key[(u, d)], cmd, tactic, sub, vid, bundle=bundle)
        used.setdefault(u, []).append(d)
        injected.append((u, d, tactic, sub, vid, tag))
    base = len(rows)
    for j, (_t, sub, tid, cmd) in enumerate(r for r in twin_rows() if r[0] == tactic):
        d = _day()
        u = _pick(base + j, d)
        if u is None:
            unplaced.append(("twin", sub, tid, d))
            continue
        r = by_key[(u, d)]
        r.process = cmd.split()[0]
        r.cmdline = cmd
        used.setdefault(u, []).append(d)
        twins.append((u, d, tactic, sub, tid))
    if unplaced:
        raise RuntimeError(f"depth4 {tactic}: could not place {len(unplaced)} rows "
                           f"on {len(clean)} clean entities: {unplaced[:5]}")
    return records, registries, sorted(injected), sorted(twins), dcfg


def _measure_once(cfg, bundle, worlds, drop):
    """Every tactic's world through the shipped endpoint pipeline. Returns
    {tactic: records}, per-variant rows, the twin test over the 5 shared
    worlds plus the 4 depth4 worlds, and per-world backtests."""
    from .validate import backtest, score_all
    per_variant, planted, recs_by_tactic, bts = [], [], {}, {}
    for tactic in sorted(TACTIC_TABLES):
        records, registries, injected, twins, dcfg = depth4_world(cfg, tactic, bundle, drop)
        recs_by_tactic[tactic] = records
        planted += twins
        run = score_all(records, registries, dcfg)
        bt = backtest(run, records, dcfg)
        bts[tactic] = {"seed": dcfg.seed, **{k: bt[k] for k in (
            "cases", "cases_per_day", "precision_day", "recall_entity", "recall_day",
            "false_benign")}}
        fbk = run["findings_by_key"]
        case_at: dict = {}
        for c in run["cases"]:
            case_at.setdefault((c.user_id, c.day), []).append(c)
        det = DETECTOR_OF_TACTIC[tactic]
        for (u, d, _t, sub, vid, tag) in injected:
            fired = any(f.detector_id == det and f.sub_technique == sub
                        for f in fbk.get((u, d), []))
            surfaced = c3 = False
            for k in range(3):
                for c in case_at.get((u, d + k), []):
                    surfaced = True
                    if any(f.detector_id == det and f.sub_technique == sub
                           for f in (list(c.window) + list(c.findings))):
                        c3 = True
            per_variant.append({"user": u, "day": d, "tactic": tactic, "sub": sub,
                                "variant": vid, "tag": tag, "fired": fired,
                                "surfaced": surfaced, "c3": c3})
    all_worlds = worlds + [(f"depth4:{t}", r) for t, r in sorted(recs_by_tactic.items())]
    twin = twin_test(all_worlds, planted, drop)
    return recs_by_tactic, per_variant, twin, bts


def measure(cfg, bundle: bool = True, worlds=None) -> dict:
    """Apply the P-DEPTH4 claim rule, with the pre-registered drop rule:
    first pass with every sub; any sub firing on a benign day in any world
    is dropped (all its variants), and the measurement is re-run ONCE."""
    from .exec_cred import twin_worlds
    if worlds is None:
        worlds = twin_worlds(cfg)
    first_recs, first_pv, first, first_bts = _measure_once(cfg, bundle, worlds, frozenset())
    drop = frozenset(s for h in first["benign_fires_by_sub"].values() for s in h)
    if drop:
        recs, per_variant, twins, bts = _measure_once(cfg, bundle, worlds, drop)
    else:
        recs, per_variant, twins, bts = first_recs, first_pv, first, first_bts
    per_sub = {}
    for sub in DEPTH4_SUBS:
        vs = [v for v in per_variant if v["sub"] == sub]
        row = {"tactic": TACTIC_OF_DEPTH4[sub], "variants": len(vs),
               "fired": sum(v["fired"] for v in vs),
               "surfaced": sum(v["surfaced"] for v in vs),
               "c3": sum(v["c3"] for v in vs),
               "twins": twins["planted_per_sub"][sub],
               "dropped": sub in drop,
               "tags": sorted({v["tag"] for v in vs if v["tag"]})}
        row["claimed"] = bool(not row["dropped"] and row["fired"] >= 1 and row["c3"] >= 1
                              and twins["pass"] and row["twins"] >= 1)
        per_sub[sub] = row
    cross = {}
    for t, r in sorted(recs.items()):
        cross.update(cross_fire(r))
    return {
        "depth4_seed": cfg.seed + DEPTH4_SEED_OFFSET, "bundle": bundle,
        "version": DEPTH4_VERSION,
        "worlds": {t: b["seed"] for t, b in sorted(bts.items())},
        "variants_defined": len(variant_rows()), "variants_injected": len(per_variant),
        "twins_defined": len(twin_rows()), "twins_planted": twins["planted_twins"],
        "variant_fired": sum(v["fired"] for v in per_variant),
        "variant_surfaced": sum(v["surfaced"] for v in per_variant),
        "variant_c3": sum(v["c3"] for v in per_variant),
        "dropped_by_rule": sorted(drop),
        "first_pass_benign_fires_by_sub": first["benign_fires_by_sub"],
        "per_variant": per_variant, "per_sub": per_sub,
        "claims": sorted(s for s, v in per_sub.items() if v["claimed"]),
        "claims_by_tactic": {t: sorted(s for s, v in per_sub.items()
                                       if v["claimed"] and v["tactic"] == t)
                             for t in sorted(TACTIC_TABLES)},
        "skipped": dict(sorted(SKIPPED.items())),
        "twin_test": twins, "cross_fire": cross,
        "reverse_cross_fire": reverse_cross_fire(),
        "backtest": bts,
        "claim_rule": ("fired>=1 AND C3 surfaced>=1 (lag<=2, the tactic's depth4 RULE "
                       "finding for the sub in the case) AND 0 benign fires in all 9 "
                       "worlds (scored, 3 holdouts, range, 4 depth4 worlds) AND planted "
                       "twins>=1; subs with any benign fire on the first pass are "
                       "dropped and the worlds re-measured once"),
    }

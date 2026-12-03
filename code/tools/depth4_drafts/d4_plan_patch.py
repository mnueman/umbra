"""Patch umbra_val/depth4.py: worlds are planned per (tactic, part) so no
world carries more than WORLD_ROW_CAP variant + twin rows."""
import pathlib

p = pathlib.Path("umbra_val/depth4.py")
s = p.read_text(encoding="utf-8")


def rep(old, new, n=1):
    global s
    c = s.count(old)
    assert c == n, (old[:70], c)
    s = s.replace(old, new)


rep('''def depth4_world(cfg, tactic: str, bundle: bool = True, drop: frozenset = frozenset()):
    """The depth4 world for ONE tactic (seed offset DEPTH4_SEED_OFFSET +
    10 x the tactic's index in sorted order). One variant day per variant
    of that tactic (subs in `drop` excluded) on a clean entity, then one
    twin day per twin (dropped subs' twins included: the twin test must
    still see them). Fixed draw order: one shuffle, one day draw per
    variant row, one per twin row.''',
'''WORLD_ROW_CAP = 60   # variant + twin rows one world can host (~35 clean entities)


def world_plan() -> list[tuple]:
    """[(tactic, part, subs)]: each tactic's subs, in sorted order, chunked
    so a world never carries more than WORLD_ROW_CAP variant + twin rows."""
    plan = []
    for tactic in sorted(TACTIC_TABLES):
        variants, twins = TACTIC_TABLES[tactic]
        part, cur, load = 0, [], 0
        for sub in sorted(variants):
            n = len(variants[sub]) + len(twins.get(sub, ()))
            if cur and load + n > WORLD_ROW_CAP:
                plan.append((tactic, part, tuple(cur)))
                part, cur, load = part + 1, [], 0
            cur.append(sub)
            load += n
        if cur:
            plan.append((tactic, part, tuple(cur)))
    return plan


def depth4_world(cfg, tactic: str, part: int = 0, subs=None, bundle: bool = True,
                 drop: frozenset = frozenset()):
    """The depth4 world for one (tactic, part) of world_plan() (seed offset
    DEPTH4_SEED_OFFSET + 10 x the tactic's sorted index + part). One
    variant day per variant of `subs` (subs in `drop` excluded) on a clean
    entity, then one twin day per twin (dropped subs' twins included: the
    twin test must still see them). Fixed draw order: one shuffle, one day
    draw per variant row, one per twin row.''')
rep('''    k = sorted(TACTIC_TABLES).index(tactic)
    dcfg = replace(cfg, seed=cfg.seed + DEPTH4_SEED_OFFSET + 10 * k)''',
'''    k = sorted(TACTIC_TABLES).index(tactic)
    if subs is None:
        subs = tuple(sorted(TACTIC_TABLES[tactic][0]))
    subs = set(subs)
    dcfg = replace(cfg, seed=cfg.seed + DEPTH4_SEED_OFFSET + 10 * k + part)''')
rep('''    rows = [r for r in variant_rows() if r[0] == tactic]''',
    '''    rows = [r for r in variant_rows() if r[0] == tactic and r[1] in subs]''')
rep('''    for j, (_t, sub, tid, cmd) in enumerate(r for r in twin_rows() if r[0] == tactic):''',
    '''    for j, (_t, sub, tid, cmd) in enumerate(r for r in twin_rows()
                                            if r[0] == tactic and r[1] in subs):''')
rep('''        raise RuntimeError(f"depth4 {tactic}: could not place''',
    '''        raise RuntimeError(f"depth4 {tactic} part {part}: could not place''')
rep('''    for tactic in sorted(TACTIC_TABLES):
        records, registries, injected, twins, dcfg = depth4_world(cfg, tactic, bundle, drop)
        recs_by_tactic[tactic] = records''',
'''    for tactic, part, subs in world_plan():
        records, registries, injected, twins, dcfg = depth4_world(
            cfg, tactic, part, subs, bundle, drop)
        wname = f"{tactic}#{part}"
        recs_by_tactic[wname] = records''')
rep('''        bts[tactic] = {"seed": dcfg.seed, **{k: bt[k] for k in (''',
    '''        bts[wname] = {"seed": dcfg.seed, "subs": list(subs), **{k: bt[k] for k in (''')
rep('''                       "finding for the sub in the case) AND 0 benign fires in all 9 "
                       "worlds (scored, 3 holdouts, range, 4 depth4 worlds) AND planted "''',
    '''                       "finding for the sub in the case) AND 0 benign fires in every "
                       "world (scored, 3 holdouts, range, every depth4 world) AND planted "''')
p.write_text(s, encoding="utf-8", newline="\n")
print("plan patch applied")

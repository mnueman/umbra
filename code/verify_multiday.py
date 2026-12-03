"""P-MULTIDAY final verification at the chosen triple (20/5/10).

- Twins on all 5 worlds (scored, range, 3 holdouts). The holdout read
  happens here, once, for the twin criteria only.
- Backup twin across all grid multipliers (falsifier check).
- Evasive + bait at the chosen triple.
- Case-level surfacing of the evasive set OFF vs ON (score_all with the
  evasive entities appended to the range world).
"""

import sys
from dataclasses import replace

sys.path.insert(0, ".")

from umbra_val.config import DEFAULT
from umbra_val.generate import generate
from umbra_val.validate import score_all
from measure_multiday import (WORLDS, run_twins, run_evasive_bait,
                              build_evasive, build_bait)

CHOSEN = dict(multiday_exfil_mult=20.0, multiday_scan_mult=5.0,
              multiday_clone_mult=10.0)


def cfg_for(seed, **over):
    kw = dict(multiday_enabled=True)
    kw.update(CHOSEN)
    kw.update(over)
    return replace(DEFAULT, seed=seed, **kw)


def main():
    print("== twins, all 5 worlds, triple 20/5/10 ==")
    allpass = True
    for seed in WORLDS:
        t = run_twins(seed, cfg_for(seed))
        ok = all(v[1] for v in t.values())
        allpass &= ok
        print(f"  seed {seed}: " + "; ".join(
            f"{n}={v[0]} {'PASS' if v[1] else 'FAIL'}" for n, v in t.items()))
    print("  twins all 5 worlds:", "PASS" if allpass else "FAIL")

    print("== backup twin across grid multipliers (falsifier) ==")
    for (e, s, c) in [(5, 2, 3), (10, 3, 5), (20, 5, 10)]:
        cfg = cfg_for(20261131, multiday_exfil_mult=float(e),
                      multiday_scan_mult=float(s),
                      multiday_clone_mult=float(c))
        t = run_twins(20261131, cfg)
        print(f"  {e}/{s}/{c}: backup fires {t['backup'][0]} "
              f"{'PASS (silent)' if t['backup'][1] else 'FAIL (FIRED)'}")

    print("== evasive + bait at 20/5/10 (range world) ==")
    ev, bait = run_evasive_bait(20261131, cfg_for(20261131))
    caught = sum(1 for v in ev.values() if v[1] and v[0] != [])
    print("  evasive:", {k: v[0] for k, v in ev.items()})
    print("  evasive caught (detector fires):",
          sum(1 for k, v in ev.items() if v[0] != []), "/8")
    print("  bait:", {k: v[0] for k, v in bait.items()})
    print("  bait new fires:", sum(1 for v in bait.values() if v[0] != []))

    print("== evasive case surfacing OFF vs ON (range world + evasive) ==")
    final_day = {"u911": 36, "u912": 36, "u913": 34, "u914": 34,
                 "u915": 34, "u916": 34, "u917": 34, "u918": 34}
    for label, cfg in (("OFF", replace(DEFAULT, seed=20261131)),
                       ("ON 20/5/10", cfg_for(20261131))):
        _, records, reg = generate(cfg)
        evrecs = [r for rs in build_evasive().values() for r in rs]
        run = score_all(records + evrecs, reg, cfg)
        surf = sorted((c.user_id, c.day) for c in run["cases"]
                      if (c.user_id, c.day) in
                      {(u, d) for u, d in final_day.items()})
        print(f"  {label}: surfaced evasive final days: {surf}")


if __name__ == "__main__":
    main()

import sys, time
from dataclasses import replace
sys.path.insert(0, ".")
from umbra_val.config import DEFAULT
from umbra_val.generate import generate
from umbra_val.validate import score_all, backtest

seed = int(sys.argv[1]) if len(sys.argv) > 1 else 20261131
triples = [(5,2,3),(10,3,5),(20,5,10)]
if len(sys.argv) > 2:
    triples = [tuple(int(x) for x in sys.argv[2].split("/"))]
for (e,s,c) in triples:
    cfg = replace(DEFAULT, seed=seed, multiday_enabled=True,
                  multiday_exfil_mult=float(e), multiday_scan_mult=float(s),
                  multiday_clone_mult=float(c))
    t0=time.time()
    _, records, reg = generate(cfg)
    run = score_all(records, reg, cfg)
    bt = backtest(run, records, cfg)
    md = [f for fs in run["findings_by_key"].values() for f in fs
          if f.detector_id.startswith("multiday")]
    md_cases = [cs for cs in run["cases"]
                if any(f.detector_id.startswith("multiday") for f in cs.findings)]
    print(f"ON {e}/{s}/{c} seed {seed}: cases {len(run['cases'])} cases/day {bt['cases_per_day']:.2f} "
          f"precision_day {bt['precision_day']} recall_day {bt['recall_day']} recall_entity {bt['recall_entity']} "
          f"false_benign {bt['false_benign']} multiday_findings {len(md)} cases_with_multiday {len(md_cases)} "
          f"elapsed {time.time()-t0:.1f}s")

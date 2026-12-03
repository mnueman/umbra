import sys, json
sys.path.insert(0, sys.argv[1])
from umbra_val.config import DEFAULT as cfg
from umbra_val.generate import generate
from umbra_val.roundtrip import parity
_e, recs, reg = generate(cfg)
test = [r for r in recs if r.day >= cfg.train_days]
sel = [r for r in test if r.known_bad] + [r for r in test if not r.known_bad][:600]
print(json.dumps(parity(sel), sort_keys=True))
from umbra_val.exec_cred import depth_world
from umbra_val.impair import impair_world
d_recs, _r, inj, _c = depth_world(cfg)
i_recs, _r2, inj2, tw2, _c2 = impair_world(cfg)
for name, rs, keys in (("depth", d_recs, {(u, d) for u, d, *_ in inj}),
                       ("impair", i_recs, {(u, d) for u, d, *_ in inj2} | {(u, d) for u, d, *_ in tw2})):
    sel = [r for r in rs if (r.user_id, r.day) in keys]
    p = parity(sel)
    print(name, json.dumps({k: p[k] for k in ("entity_days", "lines", "unparsed", "per_field_match",
                                               "rule_days", "rule_match", "mismatches", "rule_mismatches", "generator_cmdline_with_zero_execs", "generator_ps_inconsistent_days", "powershell_count_not_representable", "file_mods_below_archives", "api_counts_not_representable")}, sort_keys=True))

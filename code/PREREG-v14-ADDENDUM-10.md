# Pre-registration v14, addendum 10 (Claude Opus 5.5, Dec 3 2026, late night PT)

No em dashes. Written before any parity measurement of the change below.
Moses asked for the perimeter engine behind api.detect_events.

## P-ORGPROFILE: the org's identity becomes an input

Change (made before this file; disclosed): umbra_core/perimeter.py gets
OrgProfile(brands, domains, execs). brand_similarity, _sim,
P_IMPERSONATE, P_CT_ISSUER, P_TLS_SELF and _context read the profile from
the world (world["org"]), default SYNTHETIC_ORG = the module constants. The
train / total day counts come from the world (world["train_days"],
world["n_days"]), default 30 / 60. explain() tolerates a world without
tickets or inventory.

Already observed before this file (disclosed, not a criterion I can still
fail blind): perimeter results_hash identical on seeds 20261130, 20261201,
20261202, 20261203 between stageC (35cb5a0) and this branch.

Criterion: the full validation (UMBRA_REAL_OPENSSH set) on this branch
reproduces the v14 release results hash 65916fb8272ae378... exactly. The
run was started before this file was written; its result had not been read.

## P-PERIMWIRE: normalised perimeter events -> PRec world -> engine

Change: umbra_core/perim_assemble.py builds the perimeter engine's input
(PRec records per (actor, day) plus the context the engine reads) from
normalised events. Every rule (event vocabulary, routing to actor kinds,
each feature's definition, the first-seen and warm-up rules, the three
statistics) is written in that module's docstring, committed together
with this file, BEFORE the first parity run. umbra_val/render_perimeter.py
renders a generator world into such events. api.detect_events runs the
perimeter engine when perimeter events and a PerimeterInputs (org profile,
service catalog, org registries) are passed.

### What the synthetic world cannot be rendered as (fixed now)

Measured on the scored world's records BEFORE this file (input data, not a
parity result; tools_local/perim_world_shape.py): some records are
physically impossible as events, because the generator draws each count
independently:

| subset > superset | records |
|---|---|
| net waf_404 > waf_req | 852 of 3307 |
| host dns_uniq_parent_max > dns_q | 222 of 18000 (host dns_q is read by no detector) |
| net dns_nx > dns_q | 4 |
| net dns_ptr > dns_q | 3 |
| net smtp_unknown > smtp_rcpt | 3 |
| host dns_nx > dns_q | 1 (host dns_q read by no detector) |

Projection P (the ONLY change to a world before comparison), applied per
record:
- net waf_req := max(waf_req, waf_404, waf_vuln, waf_fingerprint)
- net dns_q := max(dns_q, dns_nx, dns_ptr + dns_axfr)
- net smtp_rcpt := max(smtp_rcpt, smtp_unknown)
(a request may be both an exploit probe and a fingerprint probe and a 404;
a PTR or AXFR query may be NXDOMAIN; so these three maxima are the
tightest consistent supersets). Host dns_q is not rendered (no detector
reads it), so the host rows need no projection.

Features read by no perimeter detector and not rendered (dropped from
both sides of the comparison): ua_scanner, dns_mx, px_hosts,
mail_auth_pass, px_dl_doc, dns_txt, host dns_q. Zero-valued features and
absent features compare equal (every detector reads r.f.get(k, 0)).

### Criteria (scored perimeter world, seed cfg.seed + PERIM_SEED_OFFSET,
and the three holdout worlds 20261201, 20261202, 20261203)

1. Field parity: the assembled world has exactly the same (key, day)
   record set as P(world), and every detector-read feature and every
   string attribute the engine reads (age, issuer, tls_cn, send_net,
   resolved_net, asn, display, age_acct) is equal on every record.
   The two statistics (dns_entropy, beacon_regular) are defined at 0.001
   resolution (rounded to 3 decimals in the core, as the generator draws
   them), so equality is exact for them too. Target: 0 disagreements.
2. Pipeline parity: score_findings and build_cases on the assembled world
   equal those on P(world) (every finding field, every case dict), and
   explain() gives the same verdict for every case. Context inputs
   (inventory, phish_sim, secondaries, tickets) are passed as
   PerimeterInputs registries, converted to the same day indices.
3. Order independence: the assembled records are identical for the
   events in rendered order and in 3 seeded permutations (seeds 1, 2, 3)
   on the scored world. If the full event list does not fit in memory for
   a permutation, the permutation test runs on the events of days 25 to 34
   (fixed here, before measuring).
4. API parity: api.detect_events on the rendered scored world's events
   with PerimeterInputs returns perimeter cases whose (key, day, risk,
   channels, families) equal build_cases on P(world); engines_run includes
   "perimeter"; without PerimeterInputs the output is byte-identical to
   today's (the existing api tests and the full validation hash).

Reported, not criteria: backtest metrics of P(world) vs the generator
world (cases, precision_day, recall_campaign, false_benign), so the cost
of the generator's impossible rows is visible; event counts; run time.

Falsifier: any of 1 to 4 fails. Then perim_assemble.py still ships (it is
the only path from events to the perimeter engine), marked "parity not
proven" in INTEGRATION.md with the measured disagreement counts.

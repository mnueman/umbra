## 5e. The perimeter engine: an integration task, not yet behind the front door

`api.detect_events` runs the endpoint and agnostic engines. It does NOT run
the perimeter engine (`umbra_core/perimeter.py`), which is the only engine
for the Reconnaissance and Resource Development agents and adds network-side
detectors for Initial Access, Command and Control and Exfiltration. Its
measured numbers (section 8) come from the synthetic perimeter world. To
run it on your data you must build its input, which is a world dict:

| Key | Content | You provide it from |
|---|---|---|
| `records` | `PRec(key, kind, day, f=features, s=strings)` per (actor, day); kind is one of net (a /24), dom (a domain), snd (a sender), acct (an account), host | the feed adapters below |
| `inventory` | your organisation's own domains (lookalike and impersonation checks compare against them) | DNS / brand inventory |
| `secondaries` | sanctioned secondary domains | DNS / brand inventory |
| `phish_sim` | phishing-simulation campaigns (so a sanctioned simulation is never a case) | security awareness tooling |
| `tickets` | change tickets per network range and time window (triage explanation) | change management |

The engine uses a fixed 60-day window (`perimeter.N_DAYS`, train days
0 to 29 = `perimeter.TRAIN_DAYS`); the integer day index is relative to
your epoch, as everywhere else.

The 39 detectors by the feed they read (`ocsf.PERIM_NEEDS`), and whether
an event adapter exists:

| Feed | Detectors | Adapter from OCSF events |
|---|---|---|
| Inbound HTTP (WAF, class 4002 inbound) | 4: P_WAF_VULN, P_WAF_404, P_WAF_FP, P_HOSTHDR_NEW | YES: `ocsf.web_to_perimeter` (per /24, day) |
| Authentication by source | spray-by-source view | YES: `ocsf.auth_to_perimeter` |
| Network flows (class 4001) | 6: P_NET_SWEEP, P_TTL, P_NET_FIRSTSEEN, P_BEACON, P_TOR, P_EGRESS_NEW | no (features: per-/24 and per-host flow counts, first-seen, periodicity) |
| DNS (class 4003) | 5: P_AXFR, P_DNS_NX, P_PTR, P_DNS_TUNNEL, P_DGA | no |
| Certificate transparency feed | 4: P_CT_LOOK, P_CT_NRD, P_CT_ISSUER, P_DANGLING | no (external feed) |
| Email gateway | 11: P_SMTP_HARVEST, P_SMTP_DHA, P_SMTP_VRFY, P_MAIL_LOOK, P_MAIL_NRD, P_MAIL_INTENT, P_IMPERSONATE, P_SND_NEW_ACCT, P_VENDOR_INFRA, P_VENDOR_LANG, P_ACCT_MAILLINK | no |
| Outbound HTTP (proxy, class 4002 outbound) | 9: P_PX_DANGLING_SERVED, P_PX_NRD, P_PX_LOOK, P_PX_PAYLOAD, P_ACCT_NEW, P_TLS_SELF, P_WEBSVC_NEWACCT, P_EXFIL_VOL, P_EXFIL_NEWDEST | no |

Each detector's exact feature names are in its `raw` function in
`perimeter._det_table()`; the synthetic generator (`umbra_val/perimeter.py`,
`_background` and `_attack`) shows a complete, consistent world. Then:
`findings = perimeter.score_findings(world)`,
`cases = perimeter.build_cases(world, findings)` (frozen gate
`perimeter.PERIM_GATE`), and `perimeter.explain(case, world, rec)` for the
code-only explanation. Convert to `CaseV1` with `engine="perimeter"` and
`surfaced_via="perimeter_span"`; the schema already has both values.
Measure it (pre-register, run on a held-out period, compare with the
synthetic numbers in section 8) before relying on it.

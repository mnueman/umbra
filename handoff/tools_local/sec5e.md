## 5e. The perimeter engine behind the front door

The perimeter engine (`umbra_core/perimeter.py`, 39 detectors) is the only
engine for the Reconnaissance and Resource Development agents and adds
network-side detectors for Initial Access, Command and Control and
Exfiltration. `api.detect_events(..., perimeter=PerimeterInputs(...))`
runs it on normalised perimeter events; `api.detect_perimeter` runs it
alone.

```python
from umbra_core import api
from umbra_core.perim_assemble import DEFAULT_CATALOG, PerimeterAssembler, PerimeterInputs
from umbra_core.perimeter import OrgProfile

inputs = PerimeterInputs(
    org=OrgProfile(brands=("examplecorp",), domains=("examplecorp.com",),
                   execs=("Jane Doe",)),               # who attackers imitate
    catalog=DEFAULT_CATALOG,                            # public defaults; add your Tor list
    inventory={"examplecorp.com": "", "examplecorp-events.com": "2026-12-01"},
    phish_sim={"examplec0rp-hr.com": ("2026-12-14", "2026-12-18")},
    secondaries=("192.0.2.0/24",),                      # authorised AXFR clients
    tickets=({"ticket": "CHG-1", "net": "198.51.100.0/24",
              "start": "2026-12-11", "end": "2026-12-12"},))
out = api.detect_events(endpoint_events, "2026-11-02", registries,
                        perimeter=inputs, perimeter_events=perimeter_events)
# or, for inputs too large to hold in memory (millions of DNS events):
asm = PerimeterAssembler("2026-11-02", inputs)
for day_index, day_events in your_store.days():        # increasing day order
    asm.add_day(day_index, day_events)
out = api.detect_perimeter(asm, "2026-11-02", inputs)
```

**Inputs.** `umbra_core/perim_assemble.py` turns events into the engine's
per-(actor, day) records; its docstring is the complete rule book (every
feature, the warm-up and first-seen rules, every tie rule). Actors:
`net:` an inbound source /24 (IPv6 /48), `dom:` an external domain, `snd:`
a sender at a freemail domain, `acct:` an account path on a file / paste /
form service, `host:` an internal host. Event shapes it reads:

| Feed | Event (class, direction) | Detectors it enables |
|---|---|---|
| Edge firewall | 4001 inbound: src_ip, dst_ip, dst_port, ip_ttl, src_asn | P_NET_SWEEP, P_TTL, P_NET_FIRSTSEEN, P_SEQ_SIBLING |
| Web server / WAF, storage access log | 4002 inbound: src_ip, url_host, url_path, status_code; service "object_storage" | P_WAF_VULN, P_WAF_404, P_WAF_FP, P_HOSTHDR_NEW |
| Authoritative DNS | 4003 inbound: src_ip, query, qtype, rcode | P_AXFR, P_DNS_NX, P_PTR |
| MTA / email gateway | 4009 smtp_command (RCPT / VRFY / EXPN, reply) and message (from, display, reply_to, sending_ip, links, content tags, ages) | P_SMTP_HARVEST, P_SMTP_DHA, P_SMTP_VRFY, P_MAIL_LOOK, P_MAIL_NRD, P_MAIL_INTENT, P_IMPERSONATE, P_SND_NEW_ACCT, P_VENDOR_INFRA, P_VENDOR_LANG, P_ACCT_MAILLINK |
| Certificate Transparency monitor | CT_CLASS 999001 (Umbra extension): domain, issuer | P_CT_LOOK, P_CT_NRD, P_CT_ISSUER, P_DANGLING (with the next row) |
| Subdomain-takeover scanner | DANGLING_CLASS 999002 (Umbra extension): domain | P_DANGLING, P_PX_DANGLING_SERVED |
| Web proxy | 4002 outbound: src_host, method, url_host, url_path, status, referrer_host, content_type, file_name, tags, TLS fields, bytes_out | P_PX_NRD, P_PX_LOOK, P_PX_PAYLOAD, P_ACCT_NEW, P_TLS_SELF, P_WEBSVC_NEWACCT, P_EXFIL_VOL, P_EXFIL_NEWDEST |
| Internal resolver | 4003 outbound: src_host, query, rcode (answer_ip feeds P_SEQ_INFRA) | P_DNS_TUNNEL, P_DGA |
| Egress flows | 4001 outbound: src_host, dst_ip, dst_port, bytes_out, time | P_BEACON, P_TOR, P_EGRESS_NEW, P_EXFIL_VOL (SFTP) |

Enrichments the engine expects on events, and that you supply upstream:
`domain_age_days` / `sender_domain_age_days` (WHOIS / RDAP registration
age), `sender_account_age_days` (when your gateway knows it), `src_asn`,
and content verdicts as `tags` (mail: info_request, form_attachment,
credential_link, macro_attachment, payload_link, via_service,
payment_language; proxy: credential_form, injected_script, ad_redirect,
dual_use_tool). Umbra does not classify mail bodies or web pages itself.
The `ServiceCatalog` names shared infrastructure (freemail, file / paste
/ form services, cloud storage, webhooks, search engines, ad networks)
and the Tor relay list (empty by default: load it from the public Tor
consensus, which changes hourly).

**Measured (P-PERIMWIRE, PREREG-v14-ADDENDUM-10 / 11, all four criteria
pass; tools/perim_parity_result.json, tools/perim_api_parity_result.json).**
The synthetic perimeter worlds (scored seed and three holdouts) rendered as
events, about 5.1 million per world (one per distinct DNS name, as real
resolver logs are), reassembled by the core with 0 disagreements on every
record and every engine-read feature; findings, cases and verdicts
identical to the engine's on the generator's own records; identical under
3 event-order permutations; and `api.detect_events` returns the same 118
scored-world cases with the same output hash for two different event
orders. The generator draws some counts that no real log can produce (852
records with more 404s than requests and a handful like it); the
pre-registered projection raised the superset and changed no backtest
number on any world.

**What this does NOT show.** That the engine's synthetic accuracy (section
8) holds on your traffic: the parity proves the event path computes what
the engine was measured on, nothing more. Three statistics have frozen
definitions that were never measured on real data: label entropy, the DGA
heuristic (`perim_assemble.is_dga`: 12+ characters, alphanumeric, vowel
share at most 0.25, entropy at least 3.2 bits) and beacon regularity (1
minus the coefficient of variation of connection gaps, at least 6
connections per destination per day). The perimeter percentiles calibrate
against your own baseline window, so volumes rescale automatically, but
the daily budget (8 perimeter cases) and the gate were tuned on the
synthetic range world. Pre-register and measure on a held-out month of
your own logs before relying on it.

**Cases.** One per actor per surfaced day, inside the perimeter daily
budget; `surfaced_via` is `perimeter_span` (two or more channels within
the co-occurrence span) or `rule_anchor` (a campaign-bound RULE finding
at pct >= 0.999 on mail, proxy or CT). Each carries the code verdict from
`perimeter.explain` (benign_explained only from a verified registry: an
authorised test ticket or the org's domain inventory; otherwise
suspicious or malicious) and playbook P0 (enrich, snapshot, open case;
tier 0). Auto-clear is disabled. On the scored world: 118 cases, 90
perimeter_span and 28 rule_anchor; verdicts 98 suspicious, 18 malicious,
2 benign_explained.

**Fixed while wiring it.** The organisation is an input (`OrgProfile`):
before v14 the brands, domains and executive names were module constants
of the fictional "umbracorp". Making it an input exposed a bug present
since v7: `brand_similarity` compared a homoglyph-normalised candidate
against the RAW brand, so any brand containing k, 0, 1, 3, 4, rn or vv
(acmebank, kraken) could never match a look-alike. Fixed (skeleton to
skeleton); the synthetic brands are their own skeletons, so no synthetic
number moved (the validation hash is unchanged).

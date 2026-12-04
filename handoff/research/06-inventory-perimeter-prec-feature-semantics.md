# Subagent: Inventory perimeter PRec feature semantics

Source: agent-a86095bb7708ffa75.jsonl

## Task given to the subagent (verbatim)

Read-only research. Do NOT modify any file.

Codebase: C:\Users\okori\umbra\dev3\code (Python). `umbra_core/perimeter.py` holds a security "perimeter" detection engine; its 39 detectors are in `_det_table()` and read per-(actor, day) records `PRec(key, kind, day, f: dict numeric features, s: dict string attributes)`, kind in net/dom/snd/acct/host. The synthetic world that produces those records is in `umbra_val/perimeter.py` (class `_World`, `_background(w)`, `_attack(...)`, `_mark`, `generate_perimeter(seed)`), plus `_context(world)` in umbra_core/perimeter.py.

I am going to write adapters that build these PRec records from normalised security EVENTS (network flows, DNS queries, inbound HTTP/WAF, outbound proxy, SMTP sessions, inbound mail messages, certificate-transparency entries). I need an exact inventory.

For EVERY feature key that appears in r.f (numeric) and r.s (string) across the generator and detectors (e.g. fw_dst_ips, fw_ports, waf_req, waf_vuln, waf_404, waf_fingerprint, bucket_probe, host_header_org, ttl_probe, dns_q, dns_nx, dns_ptr, dns_axfr, smtp_rcpt, smtp_unknown, smtp_vrfy, mail_in, mail_info_request, mail_attach_form, mail_attach_macro, mail_payload_link, mail_cred_link, mail_via_service, mail_payment_lang, mail_reply_mismatch, mail_linked_new_sender, ct_certs, dns_dangling, px_visits, px_dl_exe, px_dl_tool, px_cred_form, px_script_fetch, px_search_ref, px_ad_redirect, px_injected, tls_sni_match, tls_self_signed, px_connect_fail, dns_uniq_parent_max, dns_entropy, dns_long_labels, dga_names, beacon_regular, websvc_new_acct, webhook_new, webhook_posts, tor_conns, egress_new_dst, sftp_new_dst_mb, cloud_new_acct, cloud_mb, and s keys age, issuer, tls_cn, display, age_acct, send_net, and any others you find), report:
1. Which PRec kind(s) carry it and the key format (e.g. "net:198.51.100.0/24", "dom:example.net", "host:...").
2. Value type and semantics as the GENERATOR sets it: count of what? 0/1 flag meaning what? fraction? score in [0,1]? entropy in bits? megabytes? Quote the generating code with file:line. Give the typical BENIGN background range and typical ATTACK values.
3. Which detectors read it (from _det_table).
4. For derived/statistical features (beacon_regular, dns_entropy, dns_uniq_parent_max, dns_long_labels, dga_names, egress_new_dst, host_header_org, tls_sni_match, px_injected, etc.), say exactly how the generator produces the number (is it a random draw, or computed from something?).

Also report:
- `_context(world)`: every world key it reads and what each holds (inventory, phish_sim, secondaries, tickets, vendor_nets, org_issuers, seen_net/seen_acct/seen_dom, first_day), with file:line, and which are computed from records vs supplied.
- Module constants ORG_DOMAINS, EXECS, DHA_MIN_UNKNOWN, BRANDS or similar: values and where used. These are org-specific and must become inputs.
- `score_findings`, `build_cases`, `explain`, `backtest`: their inputs/outputs (dict shapes), what `case` dicts contain, and any dependency on N_DAYS / TRAIN_DAYS / record ordering.
- How the world's `records` list is ordered and whether every (key, day) has a record or only active ones (do benign actors have records on every day? does score_findings need train-window records for novelty baselines?).

Output: a compact markdown table per kind (feature | type & semantics | generator file:line | benign range | attack values | read by), then the other sections. Quote code; do not guess; mark anything ambiguous. Keep it under ~3000 words.

## Final report (verbatim)

# Perimeter feature inventory

I only read files and changed nothing. Line references use **V:** for `umbra_val/perimeter.py` (the generator) and **C:** for `umbra_core/perimeter.py` (the detectors).

## How the generator builds records

- `w.add(r, k=v)` adds to the feature: `r.f[k] = r.f.get(k,0)+v` (V:51-53). Every feature is a **per-(key, day) sum**, so a flag set twice on the same actor-day becomes 2 (for example, the `snd:` vendor flags). Three features are assigned directly instead of summed: `dns_entropy`, `beacon_regular` and `dns_long_labels` (V:215-216, 224, 582-583, 586, 591, 597, 612).
- `_ri(rng, lo, hi)` draws a uniform integer in [lo, hi] (V:56). Every feature is a random draw from a fixed range. **None is computed from underlying events.** The exceptions are a few ratios fixed to `waf_req` or `dns_q`, noted below.
- Bug, harmless: V:91 `r.waf_404 = 0` sets a Python attribute, not `r.f`. It has no effect.
- `F(r,k)=r.f.get(k,0)` (C:321), so a missing key reads as 0.

## kind = net (key `net:a.b.c.0/24`, an external source /24)

The background populations are research scanners (`net:71.*`, every day), 3000 "radiation" nets (sporadic), resolvers (`net:8.*`, every day), mail relays (`net:40.*`, every day), and a pentest net (`net:100.*`, days 41-42).

| feature | type and semantics | generator | benign | attack | read by |
|---|---|---|---|---|---|
| fw_dst_ips | count of distinct org destination IPs touched by the /24 in a day | V:88,97,104,234 | research 380-512; radiation 1-6; spray 20-80; pentest 300-500 | 1595.001 400-512 (slow variant 90-130/day for 4 days); 1590.005 200-512; 1590.002 axfr 30-120; 1589.002 vrfy 10-40 | P_NET_SWEEP (`_lg(ips)*(1 if ports<=10 else .6)`), P_NET_FIRSTSEEN (in the volume sum and the sub choice) |
| fw_ports | count of distinct destination ports | V:88,97,104,234 | research 20-120; radiation 1-3; pentest 200-1000 | 2-8 | P_NET_SWEEP (multiplier) |
| waf_req | count of inbound HTTP requests seen at the WAF | V:89,99,105,235 | research 50-300; radiation 1-5 (30% of days); spray 20-90; pentest 500-2000 | 1595.002 800-3000 / 60-150 / 5-12; 1595.003 2000-8000; 1592.002 100-300 | P_HOSTHDR_NEW, P_NET_FIRSTSEEN; the denominator of the 404 ratio in the FIRSTSEEN sub |
| waf_vuln | count of requests matching vulnerability or exploit signatures | V:89,105,235 | research 0-12; spray 1-4; pentest 30-90 | 1595.002 60-200 / 15-40 / 3-6 | P_WAF_VULN (`vuln*(2 if host_header_org else .3)`), the P_HOSTHDR_NEW sub |
| waf_404 | count of 404 responses, generated as `int(waf_req*ratio)` | V:92 (×0.6), V:99 (radiation 1-5), V:106 (×0.8), V:237 (×0.7) | 0.6-0.8 of waf_req | 1595.003 ×0.9-0.95; 1595.002 ×0.7 | P_WAF_404 (`_lg(404)+_lg(bucket_probe)`), the FIRSTSEEN sub (>0.8·req gives T1595.003) |
| waf_fingerprint | count of tech-fingerprinting requests (version probes, banner paths). The generator does not define it further | V:90 | research 0-8 | 1592.002 60-200 / 25-60; 1590.002 slow 10-30; 1590.005 dist 8-20 | P_WAF_FP (`_lg(fp)*(1.5 if hho else .5)`), the P_HOSTHDR_NEW sub |
| host_header_org | 0/1 flag: requests used an org hostname in Host (targeted, not IP-only spray) | V:236 (pentest only) | 0 for all background except pentest=1 | 1 on most WAF attacks | P_WAF_VULN, P_WAF_FP, P_HOSTHDR_NEW; `_context.seen_net` (C:548) |
| bucket_probe | count of cloud bucket-name guesses against org-named buckets | — | absent | 1595.003 bucket 200-900 (V:361) | P_WAF_404, P_NET_FIRSTSEEN |
| ttl_probe | count of TTL-expiring (traceroute) packets | — | absent | 1590.004 120-900 (V:379-383) | P_TTL, P_NET_FIRSTSEEN |
| ua_scanner | 0/1 flag: known scanner user-agent | V:90,108 | research 1; spray 50% | 1595.002 scanner_ua 1 | **no detector reads it** |
| dns_q | count of queries to the **authoritative** org DNS from this /24 | V:112,118,236 | resolvers 200-2000; radiation 1-20; pentest 200-900 | 300-9000 depending on variant | P_DNS_NX (denominator), P_NET_FIRSTSEEN |
| dns_nx | count of NXDOMAIN answers | V:113 (q×0.03-0.08), V:119 (0..q/4), V:237 (×0.6) | ratio ≤ 0.08; radiation ≤ 0.25 | ratio 0.5-0.92, or 150-450 absolute | P_DNS_NX (`_lg(nx)*nx/q`), the FIRSTSEEN sub |
| dns_ptr | count of PTR (reverse) queries | V:114 | resolvers 0-5 | 1590.005 250-512; 1590.004 60-300; 1595.001 100-500 | P_PTR, the FIRSTSEEN sub |
| dns_axfr | count of AXFR zone-transfer attempts | — | absent | 1-4 (V:365) | P_AXFR (`10*axfr` unless the /24 is in `secondaries`) |
| dns_mx | count of MX queries | — | absent | 10-40 (V:401) | **no detector reads it** |
| smtp_rcpt | count of RCPT TO commands in SMTP sessions from the /24 | V:122,126 | relays 50-500; spam 1-20 | harvest 300-1500; slow 40-80; vrfy 5-20 | P_SMTP_HARVEST, P_SMTP_DHA, P_NET_FIRSTSEEN |
| smtp_unknown | count of 550 unknown-recipient replies | V:122,127 | relays 0-3; spam 0..min(8, rcpt) | 250-1400; slow 30-60; vrfy 3-15 | P_SMTP_HARVEST (`_lg(u)*u/rcpt`), P_SMTP_DHA (needs u ≥ 100 and u ≥ 0.5·rcpt) |
| smtp_vrfy | count of VRFY/EXPN commands | — | absent | 50-400 (V:403) | P_SMTP_VRFY (`3*_lg`), P_NET_FIRSTSEEN |
| s.asn | ASN string | V:93 (`"AS-research"`), V:100,109; attack V:294 | — | the shared ASN identifies sibling nets | P_SEQ_SIBLING (C:638-649: ≥ 3 nets with findings in one ASN on one day; `"AS-research"` is excluded) |

## kind = dom (key `dom:<fqdn>`)

The CT, mail-sender and proxy-destination roles all share one record per domain per day.

| feature | type and semantics | generator | benign | attack | read by |
|---|---|---|---|---|---|
| s.age | string integer: **domain registration age in days** on that day | V:133,140,150,155,162,179,185,197; attack `D()` V:301 | vendors 500-5500; newsletters 400-3400; tail 60-6000 (8% are 2-31); launch 3-30; org "4000" | 1-20 | `_age` (default 9999) feeds `_young` (age < 32 gives (32-age)/32), P_VENDOR_LANG (age > 365) |
| s.issuer | CT certificate issuer name | V:162 (`"OrgCA"`), V:167,172 (`FREE_CA="FreeCA"`) | org "OrgCA"; similar companies FreeCA | FreeCA | P_CT_ISSUER; `_context.org_issuers` |
| s.tls_cn | CN of the server certificate seen at the proxy | V:207 | `vpn.partner.example` | the domain itself, or `umbracorp.com` (V:540) | P_TLS_SELF (`brand_similarity(cn)`) |
| s.send_net | /24 the mail was sent from (string) | V:133 vendor_net | a fixed /24 per vendor | 1586.002: a new /24 (V:528) | P_VENDOR_INFRA; `_context.vendor_nets` |
| s.resolved_net | /24 the domain resolves to | attack `D()` V:302 only | absent | the attacker net | P_SEQ_INFRA (C:623-636: the domain resolves into a net that had a net or dns_auth finding within the last 0-14 days) |
| ct_certs | count of CT log entries for the domain that day | V:161,166,171,242 | org every 5th day 1; similar companies 1 (60% of days); squats 1 (15%) | 1-3 on the registration day, ≤ 6 days before use | P_CT_LOOK, P_CT_NRD, P_CT_ISSUER, P_DANGLING (×2 when present); `_context.org_issuers` |
| dns_dangling | 0/1 flag: an org subdomain whose CNAME or bucket target is unclaimed (takeover-able) | — | absent | 1584.001: 1 on `<sub>.umbracorp.com` (V:497) | P_DANGLING, P_PX_DANGLING_SERVED, P_PX_PAYLOAD gate |
| mail_in | count of inbound messages from the domain | V:132,137,149,154 | vendors 1-30; newsletters 20-400; newco 1-5; launch 1-3 | 2-25 | the gate on every dom mail detector; `vendor_nets` |
| mail_auth_pass | 0/1 flag: SPF/DKIM/DMARC pass | many places | 1 | 70% get 1 | **no detector reads it** |
| mail_info_request | 0/1 flag: the body asks for information | sim V:253 | phish-sim only | T1598.* 1 | P_MAIL_NRD, P_MAIL_INTENT, `mail_sub` |
| mail_attach_form | 0/1 flag: a form attachment | — | — | T1598.002 | P_MAIL_INTENT, `mail_sub` |
| mail_cred_link | 0/1 flag: link to a credential page | sim V:252 | sim only | T1598.003; 1586.002 link | P_MAIL_NRD, P_MAIL_INTENT, P_VENDOR_INFRA, P_VENDOR_LANG |
| mail_attach_macro | 0/1 flag: macro attachment | — | — | T1566.001 | P_MAIL_NRD, P_MAIL_INTENT, `mail_sub` |
| mail_payload_link | 0/1 flag: link to a payload | — | — | T1566.002 | P_MAIL_NRD, P_MAIL_INTENT, `mail_sub` |
| mail_via_service | 0/1 flag: sent through a third-party service (T1566.003 / T1598.001) | — | — | 1 | `mail_sub` only (it sets the sub label, not the score) |
| mail_payment_lang | 0/1 flag: payment or bank-change language | — | — | 1586.002 bank_change / reply_to | P_VENDOR_INFRA, P_VENDOR_LANG |
| mail_reply_mismatch | 0/1 flag: Reply-To differs from From | V:139 (newsletters where hash%7==0) | about 1/7 of newsletters | 1586.002 reply_to | P_VENDOR_INFRA, P_VENDOR_LANG |
| px_visits | count of proxy requests to the domain | V:178,183,193,196,206 | popular 20-2000 (80% of days); tail 1-6; vendor downloads 1-10 | 1-40 | the gate on P_PX_NRD, P_PX_LOOK, P_PX_DANGLING_SERVED |
| px_hosts | count of distinct internal hosts visiting | same lines | 1-250 | 1-20 | **no detector reads it** |
| px_dl_exe | 0/1 flag: executable downloaded | V:189 (5% of tail), V:193 (vendors) | sporadic | 1608.001, 1583.008, 1566.002, 1587.003 ip_cn | P_PX_NRD, P_PX_PAYLOAD, `px_sub` |
| px_dl_tool | 0/1 flag: dual-use tool downloaded (RMM, etc.) | V:196 (`remotetool.example`, age 3650) | weekdays 50% | 1608.002, 1583.008 | P_PX_NRD, P_PX_PAYLOAD |
| px_cred_form | 0/1 flag: the page served a credential form | sim V:254 | sim only | 1608.005, 1598.003, 1584.001 app, 1587.003 | P_PX_NRD, P_PX_PAYLOAD |
| px_script_fetch | 0/1 flag: JS fetched from the domain | — | — | 1608.004, 1584.001 cname | P_PX_NRD, P_PX_PAYLOAD |
| px_search_ref | 0/1 flag: arrived through a search-engine referrer | V:187 (20% of young tail domains) | rare | 1608.006 | P_PX_NRD, `px_sub` |
| px_ad_redirect | 0/1 flag: arrived through an ad redirect (malvertising) | — | — | 1583.008 | P_PX_NRD, P_PX_PAYLOAD (×1.5) |
| px_injected | 0/1 flag: a script injected into a page (drive-by / T1608.004). **A pure flag; the generator does not derive it from anything** | — | — | V:562 | P_PX_PAYLOAD (×2), `px_sub` |
| tls_sni_match | 0/1 flag. The generator only sets it to 1 (V:551 on 1588.004, V:558 on 1608.003). Its intended meaning, "TLS SNI matches the newly issued cert / lookalike", is **ambiguous**: no code defines it | — | absent | 1 | P_PX_NRD, `px_sub` |
| tls_self_signed | 0/1 flag: the proxy saw a self-signed certificate | V:206 (`partner-vpn.example`, every day) | partner 1 | 1587.003 | P_TLS_SELF (`4*flag*(1+sim(cn)+young)`, only if the domain was **not** in `seen_dom`) |

`brand_similarity` and `_sim` (C:245-312) are computed from the key string against ORG_BRANDS and ORG_DOMAINS. They feed P_MAIL_LOOK, P_CT_LOOK, P_CT_NRD, P_PX_LOOK, the P_MAIL_INTENT and P_PX_PAYLOAD gates, and P_TLS_SELF (on tls_cn).

## kind = snd (key `snd:local@freemail-domain`)

| feature | semantics | generator | benign | attack | read by |
|---|---|---|---|---|---|
| mail_in, mail_auth_pass | message count, 0/1 auth pass | V:144, V:512 | 1 | 1-3 | not read for snd |
| s.display | From display name | V:145 `"Customer N"`; V:262 `EXECS[0]` (name collision, day 44) | — | an EXECS name | P_IMPERSONATE (`display in EXECS`) |
| s.age_acct | string integer: **sender mailbox age in days** | — | **absent on benign** | 1-10 (V:514) | P_SND_NEW_ACCT (< 30) |
| mail_payment_lang, mail_reply_mismatch, mail_info_request | 0/1 flags | V:516-520 | — | — | P_IMPERSONATE, P_SND_NEW_ACCT |

## kind = acct (key `acct:<service>/<account>`, for example `acct:fileshare.example/x123`)

| feature | semantics | generator | benign | attack | read by |
|---|---|---|---|---|---|
| px_visits / px_hosts | proxy hits / distinct hosts on that account path | V:202, V:472 | 1-5 / 1-3, 8-20 random accounts per day | 2-12 / 2-8 | px_visits is not read (P_PX_PAYLOAD is not gated by it) |
| px_dl_doc | 0/1 flag: document downloaded | V:204 (30%) | — | 1583.006 lone | **not read** |
| px_dl_exe, px_script_fetch, px_cred_form | 0/1 flags | V:474-478 | — | — | P_PX_PAYLOAD, P_ACCT_NEW |
| mail_linked_new_sender | 0/1 flag: the account URL appeared in mail from a new sender | V:474-478 | absent | 1 | P_ACCT_NEW, P_ACCT_MAILLINK (`4*flag`, mail channel) |

P_ACCT_NEW fires only when the account key is **not** in train-window `seen_acct`. Benign accounts are random each day, so in practice they are always new and the 2.0 base fires.

## kind = host (key `host:<internal name>`, 300 hosts, all present every day)

| feature | type and semantics | generator | benign | attack | read by |
|---|---|---|---|---|---|
| dns_q | count of internal resolver queries | V:211 | 500-5000 | not set | **not read for host** |
| dns_txt | count of TXT queries | V:212 (`int(q*0.01)`), AV +300-900 | 5-50; AV 300-950 | 1071.004 800-3000 (×0.4 slow); 1102.002 +100-300 | **not read** |
| dns_nx | count of NXDOMAIN | V:212 | 5-60 | 1568.002 400-2000; others +50-200 | P_DGA (`0.5*_lg`) |
| dns_uniq_parent_max | **max, over parent domains, of distinct child names queried under one parent** (the unique-subdomain count). A random draw | V:213, AV V:223 | 5-50; AV hosts 305-950 | 800-3000 (slow ×0.4) | P_DNS_TUNNEL (`_lg(uniq)*max(0, entropy-3)`) |
| dns_entropy | Shannon entropy in **bits per character** of query labels. Random: `2.8+0.6*U` | V:215; AV `3.9+0.3U` V:224 | 2.8-3.4; AV 3.9-4.2 | `4.3+0.4U` (V:582) | P_DNS_TUNNEL |
| dns_long_labels | count of queries with long labels (threshold undefined; Elastic cites more than about 50 characters, **ambiguous**). Random | — | absent | 200-1500 (V:583) | P_DNS_TUNNEL (`2*_lg`) |
| dga_names | count of names classified as DGA-like. Random; **no classifier exists** | — | absent | 300-1500 (×0.4 slow) (V:588) | P_DGA, sub choices |
| beacon_regular | score in [0,1] for periodicity of the host's outbound connections. Random, not computed from timing | V:216 `0.2*U` | 0-0.2 | 0.8-0.95 (V:586, 591, 597, 612) | P_BEACON (`10*max(0, x-0.5)`) |
| egress_new_dst | count of external destinations contacted for the first time (never seen before). Random | — | absent | 1-4 | P_EGRESS_NEW (`3*x`) |
| websvc_new_acct | 0/1 flag: posted to a newly seen web-service account (C2 over a web service) | — | — | 1102.002 | P_WEBSVC_NEWACCT, P_BEACON sub, P_EGRESS_NEW sub |
| webhook_posts | count of POSTs to webhook endpoints | V:220 (dev hosts 5-60) | dev hosts only | 200-900 (×0.4 slow) | P_EXFIL_VOL, sub |
| webhook_new | 0/1 flag: a first-seen webhook URL | — | — | 1567.004 | P_EXFIL_NEWDEST, P_BEACON sub |
| tor_conns | count of connections to Tor relays | V:214 (=0 explicitly) | 0 | 20-200 | P_TOR (`3*_lg`) |
| sftp_new_dst_mb | **MB** uploaded over SFTP to new destinations | — | absent | 500-5000 (×0.4) | P_EXFIL_VOL, sub |
| cloud_mb | **MB** uploaded to cloud storage | V:214, 218 | 0-50; backup hosts 2000-20000 | 3000-15000 (×0.4) | P_EXFIL_VOL |
| cloud_new_acct | 0/1 flag: upload to a cloud-storage account not seen before | — | — | 1567.002 | P_EXFIL_NEWDEST |
| px_connect_fail | count of failed proxy CONNECTs | — | absent | 5-50 | P_EXFIL_NEWDEST (`2*_lg`) |

The AV-rollout confounder: hosts[120:150] become AV-like from day 50 (V:221). The fleet-prevalence damping (C:588-601) handles them.

## `_context(world)` (C:533-560)

| key | source | holds |
|---|---|---|
| first_day | **computed** from all records, train **and test** (C:539-540) | min day per key; used by P_NET_FIRSTSEEN as `(7-(day-first))/7` |
| org_issuers | computed from train-window dom records with ct_certs whose key **equals** an ORG_DOMAINS apex and that have an issuer (C:541-543) | `["OrgCA"]` |
| seen_net | computed from train net records with host_header_org (C:548) | key → True |
| seen_acct | computed from all train acct records | key → True |
| seen_dom | computed from all train dom records (any role) | key → True |
| vendor_nets | computed from train dom records with mail_in and send_net (C:554) | key → sorted list of send_net /24s |
| inventory | **supplied** `world["inventory"]` | domain → day it entered inventory (-1 = always). Populated from ORG_DOMAINS+ORG_OWNED_EXTRA (V:82-83), plus `umbracorp-events.com`: 39 |
| phish_sim | **supplied** | domain → (start, end); `_excluded_domain` exempts it from start-3 to end (C:300) |
| secondaries | **supplied** | tuple of authorised AXFR /24 strings `("192.0.2.0/24",)`, compared with the net key suffix |

`world["tickets"]` is not in `_context`. Only `explain` uses it: a list of `{"ticket", "net", "start", "end"}` (V:231).

## Org-specific module constants (C:134-145)

- **ORG_BRANDS** `("umbracorp","umbrapay")`. Used by `brand_similarity` (C:253) and the generator.
- **ORG_DOMAINS** `("umbracorp.com","umbrapay.com")`. Used by `_sim` (C:309-310), P_CT_ISSUER (C:424, checks `fqdn.split(".",1)[-1]`, so it applies to subdomains only), `_context.org_issuers` (C:542), and the generator.
- **EXECS** (4 names). Used by P_IMPERSONATE (C:391).
- **DHA_MIN_UNKNOWN** = 100. Used by P_SMTP_DHA (C:358).
- **Generator only, used by no detector:** ORG_OWNED_EXTRA (inventory seed), FREEMAIL, WEB_SERVICES, FREE_CA. ORG_NETS, CLOUD_STORAGE and WEBHOOK_SVC are defined but unused.
- **Fixed thresholds, also in C:79-92:** YOUNG_DOMAIN_DAYS 32, BASELINE_MIN_DAYS 5, NOVELTY_SD 2, FLEET_PREVALENCE 5, MIN_PCT 0.95, WINDOW_DAYS 7, HALF_LIFE_D 2, PACK_CAP 40, QUEUE_MAX_WAIT 2, PERIM_DAILY_BUDGET 8.
- **From config:** PERIMETER_RULE_ANCHOR_POSITIVE = True and PERIMETER_ANCHOR_CHANNELS = ("mail","proxy","ct") (`config.py:360-361`).

## score_findings / build_cases / explain / backtest

**`score_findings(world)`** (C:563-650)
- **Input:** a world dict with `records` plus the context keys.
- **Output:** `{(key, day): [PFinding(detector_id, family, channel, tactic, sub, pct, weight, day, key, raw)]}`, sorted.
- Per detector, it computes raw for every record of the detector's kinds.
- **Novelty:** it subtracts the actor's train mean + 2 sd, if the actor has ≥ 5 train records (C:576-587).
- **Host fleet damping** applies against the train p99.
- **Percentile** is taken against **all train-window raw values of that kind, including zeros** (C:606-616). Findings need pct ≥ 0.95.
- Two SEQ pseudo-findings are added: P_SEQ_INFRA and P_SEQ_SIBLING.

**`build_cases(world, findings, gate=None)`** (C:727-789)
- **Gate:** `{t_surface, min_channels, channel_min_pct, span_days, ct_lead_days, rule_anchor, anchor_channels, anchor_exclude}`.
- For each key and each finding day ≥ TRAIN_DAYS, it uses the window (day-7, day]. A case needs risk ≥ t_surface, ≥ 2 families, and ≥ min_channels span-gated channels. A RULE finding with pct ≥ 0.999 on an anchor channel lowers the requirement to 1 channel.
- It suppresses a key that re-surfaces within 3 days.
- **Budget queue:** it loops `for day in range(TRAIN_DAYS, N_DAYS)`, serves 8 cases per day by risk, and lets a case wait up to 2 days.
- **Case dict:** `{key, day, risk, families[], channels[], subs[], findings:[(detector_id, sub, pct, day)], served_day, dropped_by_budget_total}`.
- `world` is unused inside apart from the signature.

**`explain(case, world, rec)`** (C:792-808)
- Returns `{"verdict": "benign_explained"|"malicious"|"suspicious", "reason": str}`.
- It returns benign when the net matches a ticket within its date range, or when the domain is in `inventory`. Inventory matches at **any** day; `inv_day` is not checked here.
- It returns "malicious" when the case has a high-severity sub and ≥ 3 channels. `rec` is unused.

**`backtest(world, cases)`** (V:701-764) is harness only. It needs the generator's ground-truth fields (`known_bad`, `campaign`, `benign_tag`) and `world["campaigns"]`/`["adversarial"]`. It uses `N_DAYS - TRAIN_DAYS` for cases/day.

**Dependencies on N_DAYS and TRAIN_DAYS:**
- Days are integers 0..59. Train is day < 30 for the percentile references, novelty baselines, `seen_*`, `vendor_nets` and `org_issuers`. Cases come only from days 30-59.
- The output is independent of record order: every path sorts, and `first_day` takes a min.

## Record existence and ordering

- Records are sorted by `(day, key)` (V:692). A record exists **only for active actor-days**; `w.rec` creates it on first touch.
- **These actors have a record every day:** the 300 hosts, the 14 research nets, the 25 resolver nets, the 30 relay nets, `partner-vpn.example`, and the org domains every 5th day.
- **Everything else is sporadic:** radiation nets, vendor and newsletter senders, popular sites about 80% of days, freemail senders and acct paths.
- **Train-window records are required.** They feed the percentile reference (with no train values for a detector, it never fires, C:608-609), the novelty baselines (≥ 5 train days per actor), and every `seen_*` / `vendor_nets` / `org_issuers` lookup.
- **Adapter caveat 1:** emitting zero-valued records for inactive actor-days would change the percentile references, because zeros count in `ref`, and would also change novelty baselines.
- **Adapter caveat 2:** `first_day` treats the first record of any kind as "first seen". This includes records that hold only DNS or SMTP activity.

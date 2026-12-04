# 05. Noise control: why most anomalies never reach a human

No em dashes.

Moses (Dec 4): "make sure for all these no matter what the module... that
we ABSOLUTELY remove FALSE POSITIVE!!! And we implement some sort of
deduplication. These agents will run through billions of logs. It cant
produce hundreds of alerts a day. Nobody is there to triage them."

The noise stack has six layers. Each exists because the layer before it
was measured to be insufficient on its own.

## 1. Entity risk with decay (`risk.entity_risk`)

Findings in a 2-day window add points per entity:
points = weight x 10 x (pct - 0.95) / 0.05 x decay, with decay
0.5^(age_hours / 24). Points per detector are capped at 40 so one noisy
detector cannot dominate; at 3 or more distinct tactics (findings at pct >=
0.99) the score is multiplied by 1.5 (kill-chain breadth is the strongest
anomaly signal). Why aggregation: single anomalies are mostly benign; an
entity that is unusual in several ways at once is what matters (the core
idea of risk-based alerting).

## 2. The corroboration gate (`risk.should_surface`)

A case opens only when ALL hold:
- risk >= 35 (25 for privileged or critical entities);
- >= 2 detector families;
- >= 3 independent evidence channels (MULTI never counts; "seq" counts only
  if its window shows a category whose own channel is not already counted).

History of the numbers:
- v1 counted families; it accepted vol_failed_logons + peer_failed_logons
  (the same raw count) as two independent families. v2 switched to
  channels (data sources): errors on one channel are correlated by
  construction.
- v3 re-tuned on a range world with gaps, disagreement and slow ramps:
  min_channels 3 won (range precision 0.383 vs 0.330 at 2), at a stated
  recall cost (0.875 vs 0.958). The cost was reported, not hidden.
- t_surface 35 and channel_min_pct 0.99 were range-tuned in v5 and frozen
  with a grid hash; changing them requires a pre-registered re-freeze.

## 3. Narrow anchors (exceptions that keep the minimum at 2 channels)

- **RULE anchor** (v8): a known-bad rule at pct 1.0 on a non-sequence
  channel lets a case surface with exactly 2 channels (risk bar, 2
  families, and an ancestry check proving the second channel shares no
  root data with the rule).
- **Pivot anchor** (Dec 4, REAL-LANL-2): a pivot finding at the channel bar
  anchors the same way. Reason: a pivot is corroborated ACROSS accounts by
  construction (one machine newly serving many accounts). On LANL dev it
  added 2 of 43 red-team accounts.
- **Gap exception** (v3): a large logging gap plus specific corroboration.

## 4. Daily case budget and the watchlist

At most 25 cases per day per engine, ranked by risk (ties broken by entity
id for determinism). Near misses (risk over the bar, families enough, one
channel short) go to a WATCHLIST: never a case, never a playbook, visible.
Single-signal quiet attacks (a password spray alone, slow exfiltration
alone) stay there by design; P-SUSTAIN tried promoting repeat watchlist
entries and FAILED its criteria (recovered 7 to 12% of missed episodes,
lower precision), so it was not shipped.

Pivot exemption (Dec 4): cases carrying the pivot channel are not cut by
the per-engine budget. On LANL the attack campaign day filled all 25 slots
and the per-entity ranking dropped 5 dev red-team accounts; the victims of
one pivot are one campaign, and the alert layer below still caps what a
human sees.

## 5. Code verdicts, triage and the auto-clear that stays OFF

Every case gets a code verdict from a fixed table (malicious,
suspicious, needs_human, benign_explained). benign_explained requires a
verified registry fact (a change ticket that exists and matches host and
day, an approved tool), never a model's word.

Auto-clearing false positives is designed (six code-checked conditions:
low stakes, a verified benign reason, agreement, nothing else going on, the
pack has graduated in shadow, under a daily cap; every clear audited and
QA-sampled) but measured and left OFF: in the synthetic worlds 6 of 13
reasoned surfaced cases were known-bad (share 0.46 vs a 0.05 maximum to
enable). It fails closed: 0 code closures in every queue. A wrong close
hides an intrusion; a wrong escalation costs minutes.

## 6. The alert economy (`alerting.py`, alerting-1.5.0, all groups)

Cases from every engine (endpoint, event-level, perimeter) and every
platform pack (SRE, code, network) become incidents:

- **Deduplicate**: cases on the same entity within 7 days are one incident.
- **Campaigns**: an identical pattern on >= 3 entities is one incident.
- **Escalate only on new evidence**: a new technique, a higher severity, a
  new entity in a campaign, recurrence after a quiet day (2 days), or a
  first credential theft on a host even if a sibling host did it first.
- **One global hard cap**: 10 alerts per day across all groups. Overflow
  waits up to 2 days in priority order, then expires into the daily digest
  (counted, never silent). Code-verdict malicious incidents may exceed the
  cap (counted).
- **Analyst feedback**: a disposition suppresses only what the analyst saw
  (entity, techniques, detectors, risk, severity) for 30 days; detectors
  with < 0.1 precision over >= 20 dispositioned cases are demoted.

Every version was measured with strict retention (an attack counts only if
a human was told within the 2-day queue bound) and failures were kept:
1.0 (alert once per incident) retained 0.118 on endpoint: dedup without
escalation hides attacks. 1.1 chained unrelated entities into "campaigns".
1.2 let feedback suppress attack cases. 1.3 fixed that. 1.4 and 1.5 reached
retention 1.000 on endpoint, perimeter and reliability (15 seeds) at 7.37
alert events per day vs 9.6 cases, and FAILED on a pooled crawler / combined
stress pool where about 50 attack cases a day meet a cap of 10. That is an
open decision for Moses (what gives when real attack volume exceeds the
cap); today malicious goes over the cap, other attack incidents wait and
expire, counted.

## 7. The LLM's narrow role (`llm_review.py`)

When an LLM provider is supplied, every engine's cases (at most 50 per run,
fixed order) are reviewed:
- triage verdict: the model answers one of four verdicts; CODE keeps the
  verdict. A missing, refused, truncated, out-of-schema or LOWER answer is a
  conformance violation that escalates the case to at least needs_human.
- explanation: display text only, never read by any decision.
- the evidence bundle is built by code, size-capped; log text is data
  inside an `<evidence>` wrapper, never instructions.
Without an LLM the output is byte-identical to before. The Claude adapter
(`integrations/claude_llm.py`) uses structured output with a strict schema,
and record / replay makes runs deterministic. No model was called in this
project (it needs Moses's credentials).

Why so narrow: an LLM reading attacker-written log fields can be steered;
if it could lower a score or close a case, an attacker would aim there.
Escalate-only means a hijacked model can at worst waste analyst minutes.

## 8. Response (SOAR layer)

`response.py` and `soar.py` attach proposed playbook actions to cases
(isolate host, disable account, revoke token, ...). Nothing executes
without a policy check and, for anything consequential, a human approval.
The MCP server has no approve tool by design.

## 9. What the layers buy, measured

- Synthetic: 13.5 cases per day against a budget of 25 at recall 0.826;
  precision at budget 0.49 to 0.54 per world; 0 of 314 known-bad cases
  auto-cleared.
- LANL (real, 2,098 users): 0.87 false case-days per day on held-out users
  at 42% user recall; 1.87 alerts per day for the whole selection.
- Kubernetes lab: 0 false alerts on 24 benign identities and the control
  plane.
- Unknown-format end to end: 60 quiet days give at most 1 alert.

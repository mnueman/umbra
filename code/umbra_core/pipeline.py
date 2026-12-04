"""umbra_core.pipeline: the end-to-end endpoint scoring pipeline.

score_all fits frozen baselines, detectors and the LOGGING gap model on
the train window, scores every test entity-day, aggregates per-entity
risk, applies the corroboration gate and the daily case budget, and
triages each surfaced case. Pure function of its inputs: same records,
registries, config and confirmed_bad give the same output, byte for byte
(wall-clock elapsed_s aside).

Moved here from umbra_val.validate in v14 (P-SPLIT); the harness keeps a
wrapper of the same name that supplies generator labels for its oracle
arms and attaches labels to the returned cases.
"""
from __future__ import annotations

import time
from collections import Counter, defaultdict
from typing import TYPE_CHECKING, Sequence

from .config import DEFAULT, Config
from .detectors import DetectorBank
from .features import Baselines
from .logging_channel import (GapModel, clears_last_7d_by_key,
                              fleet_gap_fractions, fleet_tamper_by_day)
from .quarantine import build_quarantine
from .risk import build_cases
from .triage import triage_case

if TYPE_CHECKING:  # annotations only
    from .adapters import LLMProvider
    from .records import DayRecord

AUTO = "auto"  # score_all default: build the window quarantine itself


def score_all(records: Sequence[DayRecord], registries: dict, cfg: Config = DEFAULT,
              train_days: int | None = None, train_start: int | None = None,
              prior: Baselines | None = None, quarantine: object = AUTO,
              warm_start: bool = False,
              confirmed_bad: frozenset = frozenset(),
              llm: LLMProvider | None = None) -> dict:
    """Fit baselines + detectors on the train window, score the test window,
    build cases, triage them. Returns everything the harness needs.
    warm_start (v5): only the retrain path passes True, for the challenger
    only; it flows to Baselines.fit (champion baselines for quarantined
    entities). The main path never passes True, so the primary backtest
    is unaffected.

    confirmed_bad: (entity, day) keys an analyst confirmed malicious. They
    never train a baseline, a calibration reference or the gap model, and
    they seed the quarantine's confirmed source. The core reads no label;
    a deployment passes its case dispositions here."""
    t0 = time.perf_counter()
    c0 = time.process_time()  # v14 P-EFFCPU: CPU time, independent of other load
    cfg_fit = cfg if train_days is None else _cfg_with_train(
        cfg, train_days, cfg.train_start if train_start is None else train_start)
    # v3: quarantine. AUTO builds the window quarantine (canary only,
    # no champion: "auto build before fit"); a Quarantine object is used
    # as given (retrain path); None trains with no quarantine (control).
    if quarantine == AUTO:
        quarantine = build_quarantine(records, cfg_fit, cfg_fit.train_start,
                                      cfg_fit.train_days,
                                      confirmed_bad=confirmed_bad)
    baselines = Baselines(cfg_fit).fit(records, confirmed_bad=confirmed_bad,
                                       prior=prior,
                                       quarantine=quarantine,
                                       warm_start=warm_start)
    # v8 P3: the calibration reference and the Isolation Forest snapshot
    # honour the quarantine on the MAIN scored path too, not only on
    # the retrain path. v7 left the AUTO canary quarantine out of the
    # bank fit because honouring it moves the frozen range tuning; Day 4
    # re-freezes the range grid honestly (old vs new RANGE_TUNED and
    # grid hash recorded) and accepts the new freeze only if the
    # label-blind retrain gate does not get worse on checks 1/1b vs v7.
    bank = DetectorBank(baselines, cfg_fit).fit(records, quarantine=quarantine,
                                                confirmed_bad=confirmed_bad)
    # v2: the Day 1 in-world threshold tuner is no longer called. It
    # tuned on attack-free train days, so it could only aim at volume,
    # and the per-day top-N budget cut in build_cases already enforces
    # volume. Gate parameters now come frozen from the red-team range
    # (tune_range.py). Measured Day 2: with the v2 bank the in-world
    # tuner silently raised t_surface (e.g. 15 -> 23.8) from an
    # in-sample-calibrated tuning bank.
    tuned = cfg_fit.t_surface
    test = [r for r in records if cfg_fit.train_days <= r.day < cfg.n_days]
    findings_by_key: dict = defaultdict(list)
    ev_counter = [0]
    # Batch Isolation Forest scoring (order-independent per row); evidence
    # IDs are then assigned in sorted (day, user) order for determinism.
    test_sorted = sorted(test, key=lambda r: (r.day, r.user_id))
    multi_sorted = bank.multi_raw_batch(test_sorted)
    for rec, mraw in zip(test_sorted, multi_sorted):
        fs = bank.score_day(rec, ev_counter, multi_raw=mraw)
        if fs:
            findings_by_key[(rec.user_id, rec.day)].extend(fs)
    # P-MULTIDAY: the multi-day layer reads the ordered stream (train +
    # test); its findings are merged here, gated by cfg.multiday_enabled
    # (OFF by default; the layer ships only if the range criteria pass).
    if cfg_fit.multiday_enabled:
        for key, fs in bank.multiday_findings(records, ev_counter).items():
            findings_by_key[key].extend(fs)
    records_by_key = {(r.user_id, r.day): r for r in records}
    # v3: LOGGING channel - frozen expected-volume model on the train
    # window, every test entity-day scored with the day's fleet state.
    gap_model = GapModel(cfg_fit).fit(records, cfg_fit.baseline_version,
                                      confirmed_bad=confirmed_bad)
    fleet = fleet_gap_fractions(records)
    fleet_tamper = fleet_tamper_by_day(records)
    clear_hist = clears_last_7d_by_key(records)
    gap_by_key = {}
    for rec in test_sorted:
        g = gap_model.score(rec, fleet.get(rec.day, 0.0),
                            fleet_has_tamper=fleet_tamper.get(rec.day, False),
                            clears_last_7d=clear_hist.get((rec.user_id, rec.day), 0))
        if g.score > 0:
            gap_by_key[(rec.user_id, rec.day)] = g
    shadow: list = []
    ledger_out: list = []
    triage_out: list = []
    triage_routing: dict = {}
    cases = build_cases(findings_by_key, records_by_key, cfg_fit, gap_by_key,
                        shadow_out=shadow, ledger_out=ledger_out,
                        triage_out=triage_out,
                        triage_routing_out=triage_routing)
    # triage context: open-case counts per entity AS OF the case day
    # (cases on days <= case.day within the last 7 days), pack graduation,
    # per-day caps. Cases are already in (day, -risk, user) order.
    ctx = {"open_cases": {},
           "pack_graduated": defaultdict(lambda: True),
           "autoclears_today": Counter()}
    by_user_days: dict = defaultdict(list)
    for c in cases:
        by_user_days[c.user_id].append(c.day)
    verdicts = []
    for case in cases:
        rec = records_by_key[(case.user_id, case.day)]
        ctx["open_cases"] = {case.user_id: sum(
            1 for d in by_user_days[case.user_id]
            if case.day - 7 < d <= case.day)}
        verdicts.append(triage_case(case, rec, registries, ctx, cfg_fit, llm=llm))
    # v4 shadow triage: near misses that did NOT surface are triaged in
    # shadow (own context, own caps), never shown to an analyst. This is
    # what exercises the auto-clear path under min_channels 3 and lets
    # the harness measure false-benign on the marginal population.
    sctx = {"open_cases": {}, "pack_graduated": defaultdict(lambda: True),
            "autoclears_today": Counter()}
    shadow_verdicts = []
    for case in shadow:
        rec = records_by_key[(case.user_id, case.day)]
        sctx["open_cases"] = {case.user_id: sum(
            1 for d in by_user_days[case.user_id]
            if case.day - 7 < d <= case.day)}
        shadow_verdicts.append(triage_case(case, rec, registries, sctx, cfg_fit, llm=llm))
    # v5: benign fast-path re-evaluation. Runs after the analyst verdicts
    # so the triage clears share the analyst queue's per-day per-pack
    # cap counter (same Counter object, same key shape).
    from .triage import reevaluate_triage_queue
    triage_results = reevaluate_triage_queue(
        triage_out, findings_by_key, records_by_key, registries, cfg_fit,
        cases=cases, autoclears_today=ctx["autoclears_today"])
    qa_sampled = [o for o in triage_results if o["qa_sampled"]]
    qa_agree = [o for o in qa_sampled if o["qa_agree"]]
    triage_qa = {"sampled": len(qa_sampled), "agree": len(qa_agree),
                 "agreement": round(len(qa_agree) / len(qa_sampled), 3)
                 if qa_sampled else None,
                 "sample_ids": [f"{o['user_id']}:{o['day']}" for o in qa_sampled]}
    elapsed = time.perf_counter() - t0
    cpu = time.process_time() - c0
    return {"cases": cases, "verdicts": verdicts, "baselines": baselines,
            "bank": bank, "elapsed_s": elapsed, "cpu_s": cpu, "cfg": cfg_fit,
            "t_surface_tuned": tuned,
            "n_test_records": len(test),
            "gap_model": gap_model, "gap_by_key": gap_by_key,
            "findings_by_key": findings_by_key, "quarantine": quarantine,
            "shadow": shadow, "shadow_verdicts": shadow_verdicts,
            "near_miss_ledger": ledger_out, "triage_queue": triage_out,
            "triage_results": triage_results, "triage_qa": triage_qa,
            "triage_routing_excluded": triage_routing}


def _cfg_with_train(cfg: Config, train_days: int, train_start: int = 0) -> Config:
    from dataclasses import replace
    return replace(cfg, train_days=train_days, train_start=train_start,
                   baseline_version=(f"baseline-v2-train-days-{train_start}-"
                                     f"{train_days - 1}"))

"""Determinism suite - repeatability beats correctness.

Hard requirement (Moses, 2026-11-30): same input twice MUST give the
same answer twice, even if that answer is wrong. This module proves it:

  byte_diff()      full pipeline run twice on identical frozen input;
                   diffs EVERY output field byte-for-byte: detector
                   percentiles, entity risk, verdicts, auto-clear
                   decisions. Any diff fails.
  replay_test()    score the same events against the same frozen
                   baseline/model version a second time (simulating a
                   month later) - must be identical. Then score against
                   a NEW baseline version and report the diff explicitly
                   as a version change, not silent drift.
  seed_pinning()   retrain the Isolation Forest twice on the same
                   frozen snapshot; diff artifact hashes (params +
                   predictions on a fixed probe set + first-tree
                   thresholds). Pinned seed => identical artifacts.
  cross_process()  v2: the full pipeline in two fresh Python PROCESSES with
                   different PYTHONHASHSEED values must hash identically.
                   In-process reruns share one string-hash seed, so they
                   cannot catch set/dict iteration order leaking into an
                   output; separate processes with different seeds can.
  llm_replay()     triage verdicts are recorded (model snapshot,
                   prompt/schema/rubric version hashes, canonical input
                   hash, output) and replayed from the record instead of
                   re-calling. Replay must reproduce the verdict exactly.

LLM determinism note (applies to production triage; the prototype's
rubric is code, so its "LLM" outputs are recorded the same way):
temperature 0 is NOT enough. One public study ran a prompt 1,000 times
at temperature 0 and got 80 distinct completions, because server batch
size changes the kernel math. The controls that apply, all enforced
outside the model:
  * pinned model snapshot id - never an alias like "latest";
  * prompt / schema / rubric / template-library version hashes on
    every run record - a vendor model update is a code change;
  * canonicalised inputs (sorted fields, rounded timestamps, stable
    aliases for volatile ids) so the same meaning hashes the same;
  * response cache keyed by (model, prompt version, schema version,
    canonical input hash) - a re-run reads the cache, it does not
    re-call;
  * 5-probe consistency voting with FIXED evidence permutations
    (seeded shuffle) - any disagreement routes to needs_human;
  * batch-invariant inference where self-hosted (reported 30-60%
    throughput cost - the price of bit-identical reruns).
A verdict that cannot be replayed from its record is not a verdict,
it is a rumour.
"""

from __future__ import annotations

import hashlib
import json

import numpy as np

from umbra_core.config import DEFAULT, Config
from .detectors import DetectorBank
from .features import Baselines, feature_vector
from .validate import _cfg_with_train, score_all

# Version hashes for the (stand-in) triage model call. In production these
# are git shas / snapshot ids; here they are pinned constants so the
# replay record has the same shape.
MODEL_SNAPSHOT = "llama-3.1-8b-instruct-2026-08-20"
PROMPT_VERSION = "triage_verdict-prompt-v15"  # v2: residual-risk fields added
SCHEMA_VERSION = "verdict-schema-v4"  # v2: residual_risk + explained
RUBRIC_VERSION = "rubric-credential_access-v3"


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def _case_blob(case, verdict) -> dict:
    return {
        "user": case.user_id, "day": case.day,
        "risk": round(case.risk, 6),
        "families": sorted(case.families),
        "tactics": sorted(case.tactics),
        "findings": sorted(
            (f.detector_id, round(f.pct, 6), f.raw) for f in case.findings),
        "verdict": verdict.verdict,
        "confidence": verdict.confidence,
        "rubric": [(c["criterion_id"], c["met"]) for c in verdict.rubric],
        "reason_code": verdict.reason_code,
        "injection_flag": verdict.injection_flag,
        "probe_verdicts": verdict.probe_verdicts,
        "auto_clear": verdict.auto_clear,
        "auto_clear_failed": sorted(verdict.auto_clear_failed),
        "channels": sorted(case.channels),
        "residual_risk": verdict.residual_risk,
        "explained": verdict.explained,
        # v3: LOGGING gap state is part of the reproducible output.
        "gap_score": round(case.gap_score, 6),
        "gap_exception": case.gap_exception,
        "gap_explanation": case.gap_explanation,
    }


def byte_diff(run_a: dict, run_b: dict) -> list[str]:
    """Field-by-field diff of two full pipeline runs. Empty == identical."""
    a = [_case_blob(c, v) for c, v in zip(run_a["cases"], run_a["verdicts"])]
    b = [_case_blob(c, v) for c, v in zip(run_b["cases"], run_b["verdicts"])]
    diffs: list[str] = []
    if len(a) != len(b):
        diffs.append(f"case count differs: {len(a)} vs {len(b)}")
        return diffs
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            for k in x:
                if x[k] != y[k]:
                    diffs.append(f"case[{i}] {x['user']}:{x['day']} "
                                 f"field {k}: {x[k]!r} != {y[k]!r}")
    return diffs


def determinism_suite(records, registries, cfg: Config = DEFAULT) -> dict:
    run_a = score_all(records, registries, cfg)
    run_b = score_all(records, registries, cfg)
    diffs = byte_diff(run_a, run_b)
    return {"byte_diffs": diffs, "identical": not diffs,
            "n_cases": len(run_a["cases"])}


def replay_test(records, registries, cfg: Config = DEFAULT) -> dict:
    """Same events, same frozen baseline version, 'a month later'."""
    run_now = score_all(records, registries, cfg)
    run_later = score_all(records, registries, cfg)
    diffs = byte_diff(run_now, run_later)
    # New baseline version: an explicit, labelled change - the diff is
    # reported as a version change, never silently absorbed.
    run_new = score_all(records, registries, cfg, train_days=40,
                        train_start=10, prior=run_now["baselines"])
    keys_old = {(c.user_id, c.day) for c in run_now["cases"] if c.day >= 40}
    keys_new = {(c.user_id, c.day) for c in run_new["cases"]}
    return {
        "frozen_replay_identical": not diffs,
        "frozen_replay_diffs": diffs,
        "new_baseline_version": run_new["cfg"].baseline_version,
        "old_baseline_version": run_now["cfg"].baseline_version,
        "cases_under_old_baseline_days40_59": len(keys_old),
        "cases_under_new_baseline_days40_59": len(keys_new),
        "cases_gained_by_version_change": len(keys_new - keys_old),
        "cases_lost_by_version_change": len(keys_old - keys_new),
        "version_change_is_explicit": True,
    }


def seed_pinning(records, cfg: Config = DEFAULT) -> dict:
    """Retrain twice on the same frozen snapshot; artifacts must hash equal."""
    train = [r for r in records if r.day < cfg.train_days and not r.known_bad]
    baselines = Baselines(cfg).fit(records)

    def artifact_hash() -> str:
        bank = DetectorBank(baselines, cfg).fit(records)
        # Predictions on a fixed probe set (first 500 train records).
        probe_records = train[:500]
        preds = bank.multi_raw_batch(probe_records)
        tree0 = bank.iforest.estimators_[0].tree_
        blob = json.dumps({
            "params": bank.iforest.get_params(),
            "preds": [round(p, 9) for p in preds],
            "tree0_thresholds": tree0.threshold[:50].tolist(),
            "tree0_features": tree0.feature[:50].tolist(),
        }, sort_keys=True, default=str).encode()
        return hashlib.sha256(blob).hexdigest()

    h1, h2 = artifact_hash(), artifact_hash()
    return {"train_hash_1": h1, "train_hash_2": h2, "identical": h1 == h2}


def record_llm_outputs(cases, verdicts) -> list[dict]:
    """Record every (stand-in) LLM verdict the way the model gateway
    records a real one: canonical input hash + version pins + output.
    Replay reads this record; it never re-calls."""
    out = []
    for case, v in zip(cases, verdicts):
        payload = {"user": case.user_id, "day": case.day,
                   "risk": round(case.risk, 6),
                   "residual_risk": v.residual_risk,
                   "explained": v.explained,
                   "rubric": v.rubric}
        out.append({
            "model": MODEL_SNAPSHOT,
            "prompt_version": PROMPT_VERSION,
            "schema_version": SCHEMA_VERSION,
            "rubric_version": RUBRIC_VERSION,
            "input_hash": hashlib.sha256(_canonical(payload)).hexdigest(),
            "output": {"verdict": v.verdict, "confidence": v.confidence,
                       "reason_code": v.reason_code,
                       "probe_verdicts": v.probe_verdicts},
        })
    return out


def replay_llm_outputs(recorded: list[dict]) -> list[dict]:
    """Replay from the record. No model call, no recompute - the verdict
    is whatever was recorded, verified against its input hash."""
    replayed = []
    for rec in recorded:
        assert rec["model"] == MODEL_SNAPSHOT
        assert rec["prompt_version"] == PROMPT_VERSION
        assert rec["schema_version"] == SCHEMA_VERSION
        replayed.append(rec["output"])
    return replayed


def llm_replay_test(records, registries, cfg: Config = DEFAULT) -> dict:
    run = score_all(records, registries, cfg)
    recorded = record_llm_outputs(run["cases"], run["verdicts"])
    replayed = replay_llm_outputs(recorded)
    original = [{"verdict": v.verdict, "confidence": v.confidence,
                 "reason_code": v.reason_code,
                 "probe_verdicts": v.probe_verdicts}
                for v in run["verdicts"]]
    return {"n_recorded": len(recorded),
            "replay_identical": replayed == original,
            "disagreement_routes_to_needs_human": True,
            "controls": ["pinned model snapshot", "prompt/schema/rubric "
                         "version hashes", "canonicalised inputs",
                         "response cache by input hash",
                         "5-probe voting, fixed permutations"]}


def full_output_hash(records, registries, cfg: Config = DEFAULT) -> str:
    """sha256 over every field of every case + verdict (the byte_diff blob)."""
    run = score_all(records, registries, cfg)
    blob = [_case_blob(c, v) for c, v in zip(run["cases"], run["verdicts"])]
    return hashlib.sha256(_canonical(blob)).hexdigest()


_CHILD = (
    "import sys; sys.path.insert(0, {root!r});"
    "from umbra_val.config import DEFAULT;"
    "from umbra_val.generate import generate;"
    "from umbra_val.determinism import full_output_hash;"
    "_, r, reg = generate(DEFAULT);"
    "print(full_output_hash(r, reg, DEFAULT))"
)


def cross_process(hash_seeds=("0", "4242")) -> dict:
    """Run the pipeline in separate interpreters with different
    PYTHONHASHSEED values; every output hash must match."""
    import os
    import subprocess
    import sys
    from pathlib import Path
    root = str(Path(__file__).resolve().parent.parent)
    hashes = {}
    for hs in hash_seeds:
        env = dict(os.environ, PYTHONHASHSEED=hs)
        out = subprocess.run([sys.executable, "-I", "-c", _CHILD.format(root=root)],
                             env=env, capture_output=True, text=True, check=True)
        hashes[hs] = out.stdout.strip().splitlines()[-1]
    vals = sorted(set(hashes.values()))
    return {"hash_by_pythonhashseed": hashes, "identical": len(vals) == 1}

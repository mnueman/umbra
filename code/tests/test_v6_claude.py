"""v6 (Claude Day 3 reply) tests: auto-clear OFF as shipped, the
closure-safety category, scheduled-job destination binding, per-host
fleet-suppression carve-out, holdout seeds."""

from __future__ import annotations

import copy
from dataclasses import replace

import pytest

from umbra_val.config import (AUTO_CLEAR_MIN_REASONED, DEFAULT, RANGE_SEED,
                              SEED)
from umbra_val.generate import COLLECTOR_OUTAGE_DAY, generate
from umbra_val.logging_channel import GapModel
from umbra_val.scorecard import score_auto_clear_safety
from umbra_val.seed_robustness import HOLDOUT_SEEDS
from umbra_val.triage import verify_reason


@pytest.fixture(scope="module")
def world():
    _e, records, registries = generate(DEFAULT)
    return records, registries


def test_shipped_config_has_auto_clear_off():
    assert DEFAULT.auto_clear_enabled is False
    # v8: version bumped validation-v7.0.0 -> validation-v8.0.0 (Day 4);
    # auto-clear still ships OFF. v9 (Claude Day 4 reply): bumped again
    # to validation-v9.0.0, then v10.0.0 (Claude Day 4 3 PM continuation);
    # v11 (Day 4 PM): validation-v11.0.0; rewritten to the measured
    # state, not deleted.
    assert DEFAULT.version == "validation-v13.0.0"  # v13 (Day 5 AM)


def _stats(closures, reasoned, bad, enabled=False):
    return {"enabled": enabled, "entries": 0, "parts": {},
            "code_closures": {"analyst_auto_cleared": closures,
                              "shadow_auto_cleared": 0, "triage_cleared": 0},
            "reason_informativeness": {
                "reasoned": reasoned, "reasoned_bad": bad,
                "reasoned_bad_share": round(bad / reasoned, 3) if reasoned else None}}


def test_safety_off_with_any_closure_fails():
    s, m = score_auto_clear_safety(_stats(1, 20, 5), DEFAULT)
    assert s == 0.0 and m.startswith("FAILED")


def test_safety_off_needs_non_vacuous_measurement():
    s, m = score_auto_clear_safety(_stats(0, AUTO_CLEAR_MIN_REASONED - 1, 3), DEFAULT)
    assert s == 0.0 and m.startswith("NOT PROVEN")


def test_safety_off_justified_scores_100():
    s, m = score_auto_clear_safety(_stats(0, 15, 7), DEFAULT)
    assert s == 100.0 and "OFF justified" in m


def test_safety_off_with_clean_reasons_flags_reenable_candidate():
    s, m = score_auto_clear_safety(_stats(0, 40, 0), DEFAULT)
    assert s == 100.0 and "re-enable candidate" in m


def test_safety_on_delegates_to_muse_guard():
    # ON with an empty triage queue is Muse's NOT PROVEN, unchanged.
    s, m = score_auto_clear_safety(_stats(0, 15, 7, enabled=True), DEFAULT)
    assert s == 0.0 and m.startswith("NOT PROVEN")


def test_missing_input_is_not_proven():
    s, _ = score_auto_clear_safety({}, DEFAULT)
    assert s == 0.0


def test_scheduled_job_reason_binds_destination(world):
    records, _ = world
    r = copy.copy(next(x for x in records if x.benign_change == "scheduled_job"))
    r.change_ticket, r.archive_process, r.new_egress_dest = True, True, False
    assert verify_reason(r) is True
    r.new_egress_dest = True  # forged ticket cannot launder a new destination
    assert verify_reason(r) is False


def test_fleet_suppression_carve_out_is_per_host(world):
    records, _ = world
    gm = GapModel(DEFAULT).fit(records, DEFAULT.baseline_version)
    benign = next(r for r in records if r.day == COLLECTOR_OUTAGE_DAY
                  and not r.known_bad and not r.tamper_event)
    # v5.1 lifted suppression fleet-wide when ANY host had a tamper; v6
    # keeps a non-tampered host suppressed whatever the fleet flag says.
    g = gm.score(benign, 1.0, fleet_has_tamper=True)
    assert g.suppressed and g.explanation_code == "fleet_outage"
    tampered = copy.copy(benign)
    tampered.tamper_event = True
    tampered.tamper_1102 = True
    g2 = gm.score(tampered, 1.0, fleet_has_tamper=True)
    assert not g2.suppressed


def test_holdout_seeds_are_disjoint_from_tuning_and_scoring():
    assert SEED not in HOLDOUT_SEEDS and RANGE_SEED not in HOLDOUT_SEEDS
    assert len(set(HOLDOUT_SEEDS)) == len(HOLDOUT_SEEDS) == 3


def test_disabled_auto_clear_never_closes(world):
    from umbra_val.validate import score_all
    records, registries = world
    run = score_all(records, registries, DEFAULT)
    assert all(v.auto_clear != "pass" for v in run["verdicts"])
    assert all(v.auto_clear != "pass" for v in run["shadow_verdicts"])
    assert run["triage_queue"] == []

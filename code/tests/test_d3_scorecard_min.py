"""v8 D3: Detection recall and Precision are the minimum over the scored
world plus the three holdout worlds (prereg-v8.md D3). Synthetic dicts,
no world generation: the test pins the min rule, not the worlds."""
from umbra_val.config import DEFAULT
from umbra_val.scorecard import build_scorecard


def _bt(recall_entity=0.836, precision_day=0.603):
    return {"recall_entity": recall_entity, "precision_day": precision_day,
            "cases_per_day": 8.23, "budget": 25, "false_benign": 0,
            "false_benign_rate": 0.0, "llm_calls_per_case": 4.44,
            "score_s_per_10k_records": 4.0, "score_cpu_s_per_10k_records": 4.0}


def _perim(recall_campaign=0.651, precision_day=0.889):
    return {"backtest": {"recall_campaign": recall_campaign,
                         "precision_day": precision_day,
                         "cases_per_day": 3.0, "known_bad_cases": 80,
                         "false_benign": 0,
                         "adversarial": [{"recalled": True},
                                         {"recalled": True}]},
            "claimed": [], "holdouts": []}


def _ace():
    return {"enabled": False,
            "code_closures": {"analyst_auto_cleared": 0,
                              "shadow_auto_cleared": 0, "triage_cleared": 0},
            "reason_informativeness": {"reasoned": 13, "reasoned_bad": 6,
                                       "reasoned_bad_share": 0.462}}


def _det():
    return {"byte_identical_rerun": True, "frozen_baseline_replay": True,
            "seed_pinned_retrain": True, "llm_output_replay": True,
            "cross_process_hashseed": True, "range_tuning_replay": True,
            "perimeter_identical_rerun": True,
            "perimeter_frozen_gate_replay": True}


def test_d3_recall_is_min_over_scored_and_holdouts():
    # A holdout endpoint recall below the scored value caps the category,
    # and a holdout perimeter recall below the scored value caps it too.
    holds = [{"seed": 20261201, "recall_entity": 0.872,
              "precision_day": 0.581},
             {"seed": 20261202, "recall_entity": 0.861,
              "precision_day": 0.544},
             {"seed": 20261203, "recall_entity": 0.848,
              "precision_day": 0.571}]
    perim = _perim()
    perim["holdouts"] = [{"seed": 20261201, "recall_campaign": 0.642,
                          "precision_day": 0.86},
                         {"seed": 20261202, "recall_campaign": 0.661,
                          "precision_day": 0.878},
                         {"seed": 20261203, "recall_campaign": 0.642,
                          "precision_day": 0.8}]
    card = build_scorecard(_bt(), _det(), DEFAULT, 100,
                           {"injection_pass": True, "cover_pass": True},
                           auto_clear_evidence=_ace(), perimeter=perim,
                           holdouts=holds)
    # min(0.836 endpoint scored, 0.848/0.861/0.872 holdouts, 0.651
    # perimeter scored, 0.642/0.661/0.642 holdouts) = 0.642.
    assert card["categories"]["Detection recall"]["score"] == 64.2
    assert "20261203:0.642" in card["categories"]["Detection recall"]["math"]
    # Precision min is the endpoint holdout 0.544, still above target.
    assert card["categories"]["Precision at budget"]["score"] == 100.0
    assert "20261202:0.544" in card["categories"]["Precision at budget"]["math"]


def test_d3_scored_world_alone_is_the_min_when_holdouts_are_higher():
    holds = [{"seed": 20261201, "recall_entity": 0.90,
              "precision_day": 0.70},
             {"seed": 20261202, "recall_entity": 0.91,
              "precision_day": 0.71},
             {"seed": 20261203, "recall_entity": 0.92,
              "precision_day": 0.72}]
    perim = _perim()
    perim["holdouts"] = [{"seed": 20261201, "recall_campaign": 0.70,
                          "precision_day": 0.90},
                         {"seed": 20261202, "recall_campaign": 0.71,
                          "precision_day": 0.91},
                         {"seed": 20261203, "recall_campaign": 0.72,
                          "precision_day": 0.92}]
    card = build_scorecard(_bt(), _det(), DEFAULT, 100,
                           {"injection_pass": True, "cover_pass": True},
                           auto_clear_evidence=_ace(), perimeter=perim,
                           holdouts=holds)
    # min(0.836, 0.651) = 0.651: the scored perimeter world binds.
    assert card["categories"]["Detection recall"]["score"] == 65.1


def test_d3_without_holdouts_falls_back_to_scored_worlds():
    card = build_scorecard(_bt(), _det(), DEFAULT, 100,
                           {"injection_pass": True, "cover_pass": True},
                           auto_clear_evidence=_ace(), perimeter=_perim())
    assert card["categories"]["Detection recall"]["score"] == 65.1

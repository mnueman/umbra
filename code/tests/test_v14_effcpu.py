"""v14 P-EFFCPU (PREREG-v14-ADDENDUM-15): Efficiency is scored on CPU
seconds, not wall clock, so a busy machine cannot drag the overall down;
both timing figures stay out of the results hash."""
import inspect

from umbra_val import run, scorecard


def test_efficiency_reads_cpu_seconds():
    src = inspect.getsource(scorecard)
    assert 'backtest["score_cpu_s_per_10k_records"]' in src


def test_timing_fields_are_volatile():
    for k in ("score_wall_s", "score_s_per_10k_records", "score_cpu_s", "score_cpu_s_per_10k_records"):
        assert k in run.VOLATILE


def test_pipeline_reports_cpu_time():
    from umbra_core import pipeline
    src = inspect.getsource(pipeline.score_all)
    assert "time.process_time()" in src and '"cpu_s": cpu' in src

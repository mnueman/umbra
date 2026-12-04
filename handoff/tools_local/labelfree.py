"""P-LABELFREE stage B: the harness default becomes label-free; oracle
labels are passed explicitly only where an oracle is the point."""
import pathlib


def edit(path, pairs):
    p = pathlib.Path(path)
    s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        assert s.count(old) == n, (path, old[:70], s.count(old))
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")


edit("umbra_val/labels.py", [
    ('''from __future__ import annotations


def confirmed_from_labels''',
     '''from __future__ import annotations

# v14 P-LABELFREE (PREREG-v14.md): what a harness call that names no
# confirmed_bad set gets. False = label-free, as a deployment: nothing is
# analyst-confirmed unless the caller says so. The oracle arms (the retrain
# gate's oracle row in validate._retrain_runs, and the generator's own
# canary quarantine re-pass that builds the world) pass
# confirmed_from_labels(...) explicitly.
ORACLE_BY_DEFAULT = False


def default_confirmed(records) -> frozenset:
    """confirmed_bad for a harness call that passed none."""
    return confirmed_from_labels(records) if ORACLE_BY_DEFAULT else frozenset()


def confirmed_from_labels''', 1),
])
for mod in ("features", "detectors", "logging_channel", "quarantine"):
    p = pathlib.Path(f"umbra_val/{mod}.py")
    s = p.read_text(encoding="utf-8")
    n = s.count("confirmed_bad = confirmed_from_labels(records)")
    assert n >= 1, mod
    s = s.replace("confirmed_bad = confirmed_from_labels(records)",
                  "confirmed_bad = default_confirmed(records)")
    s = s.replace("from .labels import confirmed_from_labels",
                  "from .labels import default_confirmed")
    s = s.replace("defaults\nconfirmed_bad to the generator labels (oracle), as before v14.",
                  "defaults\nconfirmed_bad to labels.default_confirmed (label-free since v14).")
    p.write_text(s, encoding="utf-8", newline="\n")
edit("umbra_val/validate.py", [
    ('''    from .labels import confirmed_from_labels
    from .risk import label_case
    if confirmed_bad is None:
        confirmed_bad = confirmed_from_labels(records)''',
     '''    from .labels import default_confirmed
    from .risk import label_case
    if confirmed_bad is None:
        confirmed_bad = default_confirmed(records)''', 1),
    ('''    confirmed_bad None (every pre-v14 caller) means the oracle arm: every
    labelled known-bad record counts as analyst-confirmed, exactly the
    pre-v14 behaviour.''',
     '''    confirmed_bad None means labels.default_confirmed: label-free since
    v14 P-LABELFREE (the oracle arms pass the label set explicitly).''', 1),
])
print("ok")

# explicit oracle arms
edit("umbra_val/validate.py", [
    ('''    (v5): passed to the challenger run only; the champion keeps False."""
    run_v1 = score_all(records, registries, cfg, train_days=30, train_start=0)
    if quarantine:
        q = build_quarantine(records, cfg, v2_start, 40,
                             champion_cases=run_v1["cases"],
                             baselines=run_v1["baselines"],
                             champion_run=run_v1)
        run_v2 = score_all(records, registries, cfg, train_days=40,
                           train_start=v2_start, prior=run_v1["baselines"],
                           quarantine=q, warm_start=warm_start)
    else:
        q = None
        run_v2 = score_all(records, registries, cfg, train_days=40,
                           train_start=v2_start, quarantine=None)''',
     '''    (v5): passed to the challenger run only; the champion keeps False.

    v14 P-LABELFREE: this is the ORACLE arm (every labelled attack day is
    treated as analyst-confirmed); the labels are passed explicitly."""
    from .labels import confirmed_from_labels
    oracle = confirmed_from_labels(records)
    run_v1 = score_all(records, registries, cfg, train_days=30, train_start=0,
                       confirmed_bad=oracle)
    if quarantine:
        q = build_quarantine(records, cfg, v2_start, 40,
                             champion_cases=run_v1["cases"],
                             baselines=run_v1["baselines"],
                             champion_run=run_v1, confirmed_bad=oracle)
        run_v2 = score_all(records, registries, cfg, train_days=40,
                           train_start=v2_start, prior=run_v1["baselines"],
                           quarantine=q, warm_start=warm_start,
                           confirmed_bad=oracle)
    else:
        q = None
        run_v2 = score_all(records, registries, cfg, train_days=40,
                           train_start=v2_start, quarantine=None,
                           confirmed_bad=oracle)''', 1),
])
edit("umbra_val/generate.py", [
    ('''    from .quarantine import build_quarantine
    q = build_quarantine(records, cfg, cfg.train_start, cfg.train_days)''',
     '''    from .labels import confirmed_from_labels
    from .quarantine import build_quarantine
    # World construction, not the system under test: keeps the labels
    # explicitly (v14 P-LABELFREE), so the generated world is unchanged.
    q = build_quarantine(records, cfg, cfg.train_start, cfg.train_days,
                         confirmed_bad=confirmed_from_labels(records))''', 1),
])
print("oracle arms ok")

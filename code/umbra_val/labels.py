"""Ground-truth label plumbing for the harness.

The core (umbra_core) never reads a label. Where the harness measures an
oracle arm (training that excludes every labelled attack day, as the
pre-v14 code did implicitly), it derives the analyst-confirmed set from
the generator's labels here and passes it to the core explicitly.
"""
from __future__ import annotations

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


def confirmed_from_labels(records) -> frozenset:
    """(entity, day) keys of every labelled known-bad record: the oracle
    stand-in for 'an analyst confirmed this day malicious'."""
    return frozenset((r.user_id, r.day) for r in records
                     if getattr(r, "known_bad", False))

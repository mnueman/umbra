"""Ground-truth label plumbing for the harness.

The core (umbra_core) never reads a label. Where the harness measures an
oracle arm (training that excludes every labelled attack day, as the
pre-v14 code did implicitly), it derives the analyst-confirmed set from
the generator's labels here and passes it to the core explicitly.
"""
from __future__ import annotations


def confirmed_from_labels(records) -> frozenset:
    """(entity, day) keys of every labelled known-bad record: the oracle
    stand-in for 'an analyst confirmed this day malicious'."""
    return frozenset((r.user_id, r.day) for r in records
                     if getattr(r, "known_bad", False))

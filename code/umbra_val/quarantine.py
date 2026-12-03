"""Harness view of umbra_core.quarantine: the confirmed-bad source
defaults to the generator labels (oracle), as before v14."""
from umbra_core import quarantine as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})

from .labels import default_confirmed


def build_quarantine(records, *args, confirmed_bad=None, **kw):
    if confirmed_bad is None:
        confirmed_bad = default_confirmed(records)
    return _core.build_quarantine(records, *args, confirmed_bad=confirmed_bad, **kw)


def required_quarantine_set(records, *args, confirmed_bad=None, **kw):
    """MEASUREMENT, never a production path: the set a quarantine must
    cover, measured against the TRUTH. A measurement against truth must
    see truth, so this defaults to the generator labels (v14 P-LABELFREE
    follow-up: the label-free default had weakened gate check 5 from 741
    to 683 required days). build_quarantine, which the system uses to
    protect its own retrain, stays label-free."""
    from .labels import confirmed_from_labels
    if confirmed_bad is None:
        confirmed_bad = confirmed_from_labels(records)
    return _core.required_quarantine_set(records, *args,
                                         confirmed_bad=confirmed_bad, **kw)

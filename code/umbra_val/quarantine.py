"""Harness view of umbra_core.quarantine: the confirmed-bad source
defaults to the generator labels (oracle), as before v14."""
from umbra_core import quarantine as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})

from .labels import confirmed_from_labels


def build_quarantine(records, *args, confirmed_bad=None, **kw):
    if confirmed_bad is None:
        confirmed_bad = confirmed_from_labels(records)
    return _core.build_quarantine(records, *args, confirmed_bad=confirmed_bad, **kw)


def required_quarantine_set(records, *args, confirmed_bad=None, **kw):
    if confirmed_bad is None:
        confirmed_bad = confirmed_from_labels(records)
    return _core.required_quarantine_set(records, *args,
                                         confirmed_bad=confirmed_bad, **kw)

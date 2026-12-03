"""Harness view of umbra_core.detectors: DetectorBank.fit defaults
confirmed_bad to labels.default_confirmed (label-free since v14)."""
from umbra_core import detectors as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})

from .labels import default_confirmed


class DetectorBank(_core.DetectorBank):
    def fit(self, records, quarantine=None, confirmed_bad=None):
        if confirmed_bad is None:
            confirmed_bad = default_confirmed(records)
        return super().fit(records, quarantine=quarantine,
                           confirmed_bad=confirmed_bad)

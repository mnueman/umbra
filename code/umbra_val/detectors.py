"""Harness view of umbra_core.detectors: DetectorBank.fit defaults
confirmed_bad to the generator labels (oracle), as before v14."""
from umbra_core import detectors as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})

from .labels import confirmed_from_labels


class DetectorBank(_core.DetectorBank):
    def fit(self, records, quarantine=None, confirmed_bad=None):
        if confirmed_bad is None:
            confirmed_bad = confirmed_from_labels(records)
        return super().fit(records, quarantine=quarantine,
                           confirmed_bad=confirmed_bad)

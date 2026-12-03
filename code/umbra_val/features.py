"""Harness view of umbra_core.features: Baselines.fit defaults
confirmed_bad to the generator labels (oracle), as before v14."""
from umbra_core import features as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})

from .labels import confirmed_from_labels


class Baselines(_core.Baselines):
    def fit(self, records, confirmed_bad=None, *args, **kw):
        if confirmed_bad is None:
            confirmed_bad = confirmed_from_labels(records)
        return super().fit(records, confirmed_bad, *args, **kw)

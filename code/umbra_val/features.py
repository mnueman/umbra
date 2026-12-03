"""Harness view of umbra_core.features: Baselines.fit defaults
confirmed_bad to labels.default_confirmed (label-free since v14)."""
from umbra_core import features as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})

from .labels import default_confirmed


class Baselines(_core.Baselines):
    def fit(self, records, confirmed_bad=None, *args, **kw):
        if confirmed_bad is None:
            confirmed_bad = default_confirmed(records)
        return super().fit(records, confirmed_bad, *args, **kw)

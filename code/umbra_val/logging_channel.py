"""Harness view of umbra_core.logging_channel: GapModel.fit defaults
confirmed_bad to labels.default_confirmed (label-free since v14)."""
from umbra_core import logging_channel as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})

from .labels import default_confirmed


class GapModel(_core.GapModel):
    def fit(self, records, baseline_version="", confirmed_bad=None):
        if confirmed_bad is None:
            confirmed_bad = default_confirmed(records)
        return super().fit(records, baseline_version,
                           confirmed_bad=confirmed_bad)

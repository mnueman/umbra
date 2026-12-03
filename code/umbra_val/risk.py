"""Harness view of umbra_core.risk: cases carry the generator labels
(known_bad, attack_type) so the scorers can measure them. The core
EntityCase has no label fields."""
from dataclasses import dataclass, fields

from umbra_core import risk as _core

globals().update({k: v for k, v in vars(_core).items()
                   if not (k.startswith("__") and k.endswith("__"))})


@dataclass
class EntityCase(_core.EntityCase):
    """Harness EntityCase: the core case plus ground truth."""
    known_bad: bool = False
    attack_type: str = ""


_CORE_FIELDS = tuple(f.name for f in fields(_core.EntityCase))


def label_case(c, records_by_key):
    """Core case -> harness case with labels from the source record."""
    if isinstance(c, EntityCase):
        return c
    r = records_by_key.get((c.user_id, c.day))
    return EntityCase(**{n: getattr(c, n) for n in _CORE_FIELDS},
                      known_bad=getattr(r, "known_bad", False),
                      attack_type=getattr(r, "attack_type", ""))


def build_cases(findings_by_entity_day, records_by_key, cfg=_core.DEFAULT,
                gap_by_key=None, shadow_out=None, ledger_out=None,
                triage_out=None, triage_routing_out=None):
    kept = _core.build_cases(findings_by_entity_day, records_by_key, cfg,
                             gap_by_key=gap_by_key, shadow_out=shadow_out,
                             ledger_out=ledger_out, triage_out=triage_out,
                             triage_routing_out=triage_routing_out)
    for lst in (shadow_out, triage_out):
        if lst is not None:
            lst[:] = [label_case(c, records_by_key) for c in lst]
    return [label_case(c, records_by_key) for c in kept]

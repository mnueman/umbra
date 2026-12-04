"""Deliverable (e): annotate every public API function and document every
public adapter method. Annotations are strings (from __future__ import
annotations); the precise types come from TYPE_CHECKING imports, so no
runtime import or behaviour changes."""
import pathlib


def edit(path, pairs):
    p = pathlib.Path(path)
    s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        c = s.count(old)
        assert c == n, (path, old[:80], c)
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")


edit("umbra_core/api.py", [
    ("import re\nfrom datetime import date, timedelta\n",
     "import re\nfrom datetime import date, timedelta\nfrom typing import TYPE_CHECKING, Sequence\n", 1),
    ("DEFAULT_BASE_DATE = ",
     "if TYPE_CHECKING:  # annotations only; nothing imported at runtime\n"
     "    from .adapters import ContextSource, LLMProvider\n"
     "    from .detectors import Finding\n"
     "    from .records import DayRecord\n"
     "    from .risk import EntityCase\n"
     "    from .triage import Verdict\n\n"
     "DEFAULT_BASE_DATE = ", 1),
    ("def finding_id(engine: str, f) -> str:", "def finding_id(engine: str, f: Finding) -> str:", 1),
    ("def to_finding(f, engine: str", "def to_finding(f: Finding, engine: str", 1),
    ("def to_verdict(v, explanation: str = \"\") -> VerdictV1:",
     "def to_verdict(v: Verdict, explanation: str = \"\") -> VerdictV1:", 1),
    ("def surfaced_via(c) -> str:", "def surfaced_via(c: EntityCase) -> str:", 1),
    ("def to_case(c, v=None, base_date: str = DEFAULT_BASE_DATE,",
     "def to_case(c: EntityCase, v: Verdict | None = None, base_date: str = DEFAULT_BASE_DATE,", 1),
    ("def detect_records(records, registries: dict, cfg: Config = DEFAULT,",
     "def detect_records(records: Sequence[DayRecord], registries: dict, cfg: Config = DEFAULT,", 1),
    ("                   train_start: int | None = None,\n                   llm=None) -> RunOutputV1:",
     "                   train_start: int | None = None,\n                   llm: LLMProvider | None = None) -> RunOutputV1:", 1),
    ("                  context=None, claims: dict | None = None,",
     "                  context: ContextSource | None = None, claims: dict | None = None,", 1),
    ("                  confirmed_bad: frozenset = frozenset(), llm=None) -> RunOutputV1:",
     "                  confirmed_bad: frozenset = frozenset(),\n"
     "                  llm: LLMProvider | None = None) -> RunOutputV1:", 1),
])
edit("umbra_core/response.py", [
    ("from .soar import (ACTION_TABLE,",
     "from typing import TYPE_CHECKING, Iterable\n\nfrom .soar import (ACTION_TABLE,", 1),
    ("RESPONSE_VERSION = ",
     "if TYPE_CHECKING:  # annotations only\n"
     "    from .detectors import Finding\n"
     "    from .triage import CompletionRecord\n\n"
     "RESPONSE_VERSION = ", 1),
    ("def select_playbooks(findings, channels, privileged: bool,",
     "def select_playbooks(findings: Iterable[Finding], channels: Iterable[str], privileged: bool,", 1),
    ("def propose_actions(case_id: str, playbook_ids, target: EntityRef,",
     "def propose_actions(case_id: str, playbook_ids: Iterable[str], target: EntityRef,", 1),
    ("                    completion_record=None) -> tuple[ProposedActionV1, ...]:",
     "                    completion_record: CompletionRecord | None = None\n"
     "                    ) -> tuple[ProposedActionV1, ...]:", 1),
])
edit("umbra_core/assemble.py", [
    ("from .records import DayRecord\n",
     "from .records import DayRecord\n\nif TYPE_CHECKING:  # annotations only\n"
     "    from .adapters import ContextSource\n", 1),
    ("from collections import defaultdict\n",
     "from collections import defaultdict\nfrom typing import TYPE_CHECKING\n", 1),
    ("def assemble(events: list, base_date: str, context=None, registries: dict | None = None,",
     "def assemble(events: list, base_date: str, context: ContextSource | None = None,\n"
     "             registries: dict | None = None,", 1),
])
edit("umbra_core/cmdline.py", [
    ("def any_view_matches(rx, cmd: str) -> bool:",
     "def any_view_matches(rx: re.Pattern, cmd: str) -> bool:", 1),
])
edit("umbra_core/pipeline.py", [
    ("from collections import Counter, defaultdict\n",
     "from collections import Counter, defaultdict\nfrom typing import TYPE_CHECKING, Sequence\n", 1),
    ("AUTO = \"auto\"",
     "if TYPE_CHECKING:  # annotations only\n"
     "    from .adapters import LLMProvider\n"
     "    from .records import DayRecord\n\n"
     "AUTO = \"auto\"", 1),
    ("def score_all(records, registries, cfg: Config = DEFAULT,",
     "def score_all(records: Sequence[DayRecord], registries: dict, cfg: Config = DEFAULT,", 1),
    ("              prior: Baselines | None = None, quarantine=AUTO,",
     "              prior: Baselines | None = None, quarantine: object = AUTO,", 1),
    ("              confirmed_bad: frozenset = frozenset(),\n              llm=None) -> dict:",
     "              confirmed_bad: frozenset = frozenset(),\n"
     "              llm: LLMProvider | None = None) -> dict:", 1),
])
edit("umbra_core/adapters.py", [
    ('''    def read(self, source_id: str, start_date: str, end_date: str) -> list[dict]:
        evs = self._events.get(source_id, [])''',
     '''    def read(self, source_id: str, start_date: str, end_date: str) -> list[dict]:
        """Events of source_id dated start_date..end_date (ISO, inclusive)."""
        evs = self._events.get(source_id, [])''', 1),
    ('''    def to_outcome(self) -> dict:
        return {''',
     '''    def to_outcome(self) -> dict:
        """The outcome dict triage.check_triage_conformance reads."""
        return {''', 1),
    ('''    def complete(self, request: LLMRequest) -> LLMResponse:
        ...''',
     '''    def complete(self, request: LLMRequest) -> LLMResponse:
        """Answer the bounded question in `request` (advisory only)."""
        ...''', 1),
    ('''    def complete(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(verdict="", termination_reason="refused",
                           completion_state="incomplete", model_id=self.model_id)''',
     '''    def complete(self, request: LLMRequest) -> LLMResponse:
        """Always refuse (the conformance check escalates to a human)."""
        return LLMResponse(verdict="", termination_reason="refused",
                           completion_state="incomplete", model_id=self.model_id)''', 1),
    ('''    def complete(self, request: LLMRequest) -> LLMResponse:
        key = request.cache_key''',
     '''    def complete(self, request: LLMRequest) -> LLMResponse:
        """Recorded answer when present; else record (record mode) or fail
        closed with a refusal (replay mode)."""
        key = request.cache_key''', 1),
    ('''    def emit(self, case: CaseV1) -> None:
        ...''',
     '''    def emit(self, case: CaseV1) -> None:
        """Deliver one validated case to the case system."""
        ...''', 1),
    ('''    def emit(self, case: CaseV1) -> None:
        problems = validate_case(case)''',
     '''    def emit(self, case: CaseV1) -> None:
        """Validate and keep the case; raise ValueError if invalid."""
        problems = validate_case(case)''', 1),
    ('''    def execute(self, action: ProposedActionV1) -> ActionResult:
        ...''',
     '''    def execute(self, action: ProposedActionV1) -> ActionResult:
        """Perform one approved action; idempotent on idempotency_key."""
        ...''', 1),
    ('''    def execute(self, action: ProposedActionV1) -> ActionResult:
        if action.tier >= 2:''',
     '''    def execute(self, action: ProposedActionV1) -> ActionResult:
        """Record what would run; refuse tier 2; report repeats as
        already_done."""
        if action.tier >= 2:''', 1),
    ('''    def context(self, entity_id: str) -> EntityContext:
        ...''',
     '''    def context(self, entity_id: str) -> EntityContext:
        """Team, privilege and criticality for one entity."""
        ...''', 1),
    ('''    def context(self, entity_id: str) -> EntityContext:
        return self._t.get(entity_id, EntityContext())''',
     '''    def context(self, entity_id: str) -> EntityContext:
        """The table entry, or the default context for unknown entities."""
        return self._t.get(entity_id, EntityContext())''', 1),
])
print("annotated and documented")

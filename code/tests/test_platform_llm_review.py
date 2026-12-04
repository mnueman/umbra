"""v1.0: the one LLM review layer also covers platform packs (code
review here), through umbra_platform.api.run. Fake provider, no network."""
from platform_bench.code_world import generate
from umbra_core.adapters import LLMResponse
from umbra_core.llm_review import LLM_REVIEW_VERSION
from umbra_platform import api


class Downgrader:
    def __init__(self):
        self.tasks = []

    def complete(self, request):
        self.tasks.append((request.task, request.bundle["engine"]))
        if request.task == "explain_case":
            return LLMResponse(text="explained", model_id="fake")
        return LLMResponse(verdict="benign_explained", model_id="fake")


def test_code_pack_cases_are_reviewed_escalated_not_lowered():
    g = generate(20261341, zig_authors=5)
    kw = dict(changes=g["changes"], languages=g["languages"], sarif=g["sarif"])
    base = api.run(["code"], [], g["base_date"], **kw)
    assert base.cases
    llm = Downgrader()
    out = api.run(["code"], [], g["base_date"], llm=llm, **kw)
    assert {e for _t, e in llm.tasks} == {c.engine for c in out.cases}
    b = {c.case_id: c for c in base.cases}
    rank = {"benign_explained": 0, "needs_human": 1, "suspicious": 2, "malicious": 3}
    for c in out.cases:
        assert c.verdict.llm_record["layer"] == LLM_REVIEW_VERSION and c.verdict.explanation == "explained"
        assert c.risk == b[c.case_id].risk
        bv = b[c.case_id].verdict.verdict if b[c.case_id].verdict else "needs_human"
        assert rank[c.verdict.verdict] >= rank[bv]
    # alerts are not reduced by a model that says "benign"
    assert sum(i.status == "alert" for i in out.incidents) >= sum(i.status == "alert" for i in base.incidents)


def test_budget_is_per_run_across_the_platform_double_pass(monkeypatch):
    from umbra_core import llm_review
    monkeypatch.setattr(llm_review, "MAX_REVIEWED", 1)
    g = generate(20261341, zig_authors=5)
    kw = dict(changes=g["changes"], languages=g["languages"], sarif=g["sarif"])
    llm = Downgrader()
    out = api.run(["code"], [], g["base_date"], llm=llm, **kw)
    assert len(out.cases) > 1
    assert sum(1 for c in out.cases if c.verdict.llm_record) == 1
    assert sum(1 for t, _e in llm.tasks if t == "triage_verdict") == 1

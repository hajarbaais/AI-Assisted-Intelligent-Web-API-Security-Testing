"""LLM gateway v1: logging, cache, budget."""
import pytest

from warden.ai.gateway import LLMBudgetExceeded, gateway, usage_summary
from warden.ai.llm import FakeLLM, LLMError
from warden.db import SessionLocal, init_db
from warden.models import Engagement, LLMCall


@pytest.fixture
def s():
    init_db()
    s = SessionLocal()
    yield s
    s.rollback()
    s.close()


def _eng(s, name="gw"):
    e = Engagement(name=name)
    s.add(e)
    s.flush()
    return e


def test_logs_call_and_caches_same_prompt(s):
    e = _eng(s)
    fake = FakeLLM({"x": 1})
    fake.last_usage = {"prompt_tokens": 10, "completion_tokens": 3}
    g = gateway(s, e.id, "test", llm=fake)
    assert g.complete_json("sys", "user", {}) == {"x": 1}
    assert g.complete_json("sys", "user", {}) == {"x": 1}
    assert len(fake.calls) == 1                       # second answer came from the cache
    rows = s.query(LLMCall).filter_by(engagement_id=e.id).order_by(LLMCall.id).all()
    assert [r.status for r in rows] == ["ok", "cached"]
    assert rows[0].prompt_tokens == 10 and rows[0].purpose == "test"
    sm = usage_summary(s, e.id)
    assert sm["used"] == 1 and sm["by_status"] == {"ok": 1, "cached": 1}


def test_cache_is_per_engagement_and_can_be_disabled(s):
    a, b = _eng(s, "a"), _eng(s, "b")
    fake = FakeLLM({"x": 1})
    gateway(s, a.id, "t", llm=fake).complete_json("s", "u", {})
    gateway(s, b.id, "t", llm=fake).complete_json("s", "u", {})
    gateway(s, a.id, "t", llm=fake, use_cache=False).complete_json("s", "u", {})
    assert len(fake.calls) == 3


def test_budget_blocks_real_calls_but_not_cache(s):
    e = _eng(s)
    fake = FakeLLM({"ok": True})
    g = gateway(s, e.id, "t", llm=fake, budget=2)
    g.complete_json("s", "1", {})
    g.complete_json("s", "2", {})
    with pytest.raises(LLMBudgetExceeded):
        g.complete_json("s", "3", {})
    assert g.complete_json("s", "1", {}) == {"ok": True}   # cached answers stay free
    assert len(fake.calls) == 2
    assert s.query(LLMCall).filter_by(engagement_id=e.id, status="budget").count() == 1


def test_errors_are_logged_and_not_cached(s):
    e = _eng(s)

    class Down:
        model = "down"

        def complete_json(self, *a):
            raise LLMError("refused")

    g = gateway(s, e.id, "t", llm=Down())
    for _ in range(2):
        with pytest.raises(LLMError):
            g.complete_json("s", "u", {})
    rows = s.query(LLMCall).filter_by(engagement_id=e.id).all()
    assert [r.status for r in rows] == ["error", "error"] and rows[0].error == "refused"
    assert rows[0].response is None

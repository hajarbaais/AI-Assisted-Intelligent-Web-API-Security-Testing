"""LLM gateway v1: every AI call of an engagement goes through here.

- logs each call in `llm_calls` (purpose, model, duration, tokens, status, prompt hash);
- caches answers: same model + same prompt in the same engagement = no new call;
- enforces a budget of real calls per engagement (settings.llm_budget).

Prompts are not stored (they contain target data), only their sha256.
The gateway is itself an LLMClient, so existing code (extract_scope) uses it unchanged:

    llm = gateway(s, engagement_id, "scope_extraction")
    llm.complete_json(system, user, schema)
"""
from __future__ import annotations

import hashlib
import json
import time

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from warden.ai.llm import LLMClient, LLMError, get_llm
from warden.config import settings
from warden.models import LLMCall

REAL_CALL = ("ok", "error")


class LLMBudgetExceeded(LLMError):
    pass


def prompt_hash(model: str, system: str, user: str, schema: dict) -> str:
    blob = json.dumps([model, system, user, schema], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def calls_used(s: Session, engagement_id: int | None) -> int:
    return s.scalar(select(func.count(LLMCall.id)).where(
        LLMCall.engagement_id == engagement_id, LLMCall.status.in_(REAL_CALL))) or 0


class GatewayClient:
    def __init__(self, s: Session, engagement_id: int | None, purpose: str,
                 llm: LLMClient | None = None, budget: int | None = None, use_cache: bool = True):
        self.s = s
        self.engagement_id = engagement_id
        self.purpose = purpose
        self.llm = llm or get_llm()
        self.model = self.llm.model
        self.budget = settings.llm_budget if budget is None else budget
        self.use_cache = use_cache

    def _log(self, **kw) -> LLMCall:
        row = LLMCall(engagement_id=self.engagement_id, purpose=self.purpose, model=self.model, **kw)
        self.s.add(row)
        self.s.flush()
        return row

    def complete_json(self, system: str, user: str, schema: dict) -> dict:
        h = prompt_hash(self.model, system, user, schema)
        chars_in = len(system) + len(user)

        if self.use_cache:
            hit = self.s.scalars(select(LLMCall).where(
                LLMCall.engagement_id == self.engagement_id, LLMCall.prompt_hash == h,
                LLMCall.status == "ok").order_by(LLMCall.id.desc()).limit(1)).first()
            if hit is not None and hit.response is not None:
                self._log(prompt_hash=h, status="cached", chars_in=chars_in, chars_out=hit.chars_out)
                return json.loads(json.dumps(hit.response))

        if calls_used(self.s, self.engagement_id) >= self.budget:
            self._log(prompt_hash=h, status="budget", chars_in=chars_in,
                      error=f"budget of {self.budget} LLM calls reached")
            raise LLMBudgetExceeded(f"LLM budget reached ({self.budget} calls for this engagement)")

        t0 = time.monotonic()
        try:
            answer = self.llm.complete_json(system, user, schema)
        except LLMError as exc:
            self._log(prompt_hash=h, status="error", chars_in=chars_in,
                      duration_ms=int((time.monotonic() - t0) * 1000), error=str(exc)[:2000])
            raise
        usage = getattr(self.llm, "last_usage", None) or {}
        self._log(prompt_hash=h, status="ok", chars_in=chars_in,
                  chars_out=len(json.dumps(answer, ensure_ascii=False)),
                  duration_ms=int((time.monotonic() - t0) * 1000),
                  prompt_tokens=usage.get("prompt_tokens"), completion_tokens=usage.get("completion_tokens"),
                  response=answer)
        return answer


def gateway(s: Session, engagement_id: int | None, purpose: str, **kw) -> GatewayClient:
    return GatewayClient(s, engagement_id, purpose, **kw)


def usage_summary(s: Session, engagement_id: int) -> dict:
    rows = s.execute(select(LLMCall.status, func.count(LLMCall.id),
                            func.coalesce(func.sum(LLMCall.prompt_tokens), 0),
                            func.coalesce(func.sum(LLMCall.completion_tokens), 0),
                            func.coalesce(func.sum(LLMCall.duration_ms), 0))
                     .where(LLMCall.engagement_id == engagement_id)
                     .group_by(LLMCall.status)).all()
    by_status = {st: n for st, n, *_ in rows}
    return {
        "budget": settings.llm_budget,
        "used": sum(by_status.get(st, 0) for st in REAL_CALL),
        "by_status": by_status,
        "prompt_tokens": sum(int(r[2]) for r in rows),
        "completion_tokens": sum(int(r[3]) for r in rows),
        "total_ms": sum(int(r[4]) for r in rows),
    }

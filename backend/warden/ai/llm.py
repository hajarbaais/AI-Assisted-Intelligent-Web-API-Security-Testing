"""LLM gateway v0: one small interface over local models served by Ollama.

Every AI call in WARDEN goes through an LLMClient so that we can log it,
budget it, and replace it with a fake in tests. No paid API.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Protocol

import httpx

from warden.config import settings

log = logging.getLogger("warden.llm")


class LLMError(RuntimeError):
    pass


class LLMClient(Protocol):
    model: str

    def complete_json(self, system: str, user: str, schema: dict) -> dict:
        """Return a JSON object that follows `schema`."""
        ...


class OllamaClient:
    def __init__(self, base_url: str | None = None, model: str | None = None,
                 timeout: float | None = None, num_ctx: int = 8192):
        self.base_url = (base_url or settings.ollama_url).rstrip("/")
        self.model = model or settings.llm_model
        self.timeout = timeout or settings.llm_timeout
        self.num_ctx = num_ctx
        self.last_usage: dict = {}

    def complete_json(self, system: str, user: str, schema: dict) -> dict:
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "format": schema,          # Ollama structured outputs (JSON schema)
            "stream": False,
            "options": {"temperature": 0, "num_ctx": self.num_ctx},
        }
        t0 = time.monotonic()
        try:
            r = httpx.post(f"{self.base_url}/api/chat", json=payload, timeout=self.timeout)
            r.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMError(f"Ollama call failed ({self.base_url}, model {self.model}): {exc}") from exc
        body = r.json()
        content = body.get("message", {}).get("content", "")
        self.last_usage = {"prompt_tokens": body.get("prompt_eval_count"),
                           "completion_tokens": body.get("eval_count")}
        log.info("llm model=%s seconds=%.1f chars_in=%d chars_out=%d",
                 self.model, time.monotonic() - t0, len(system) + len(user), len(content))
        try:
            return json.loads(content)
        except json.JSONDecodeError as exc:
            raise LLMError(f"model returned invalid JSON: {content[:200]}") from exc


class FakeLLM:
    """Test double: returns a canned answer and records the prompts it received."""

    def __init__(self, answer: dict, model: str = "fake"):
        self.answer = answer
        self.model = model
        self.calls: list[dict] = []

    def complete_json(self, system: str, user: str, schema: dict) -> dict:
        self.calls.append({"system": system, "user": user, "schema": schema})
        return json.loads(json.dumps(self.answer))


_override: LLMClient | None = None


def get_llm() -> LLMClient:
    return _override or OllamaClient()


def set_llm(client: LLMClient | None) -> None:
    """Used by tests (and later by the settings page) to swap the model."""
    global _override
    _override = client

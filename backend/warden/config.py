"""Settings, all from environment variables (see .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    database_url: str = field(default_factory=lambda: os.getenv("DATABASE_URL", "sqlite:///./warden.db"))
    redis_url: str = field(default_factory=lambda: os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    # eager = run tasks in a background thread of the API process (no Redis/Celery needed in dev)
    eager_tasks: bool = field(default_factory=lambda: _bool("WARDEN_EAGER", True))
    ollama_url: str = field(default_factory=lambda: os.getenv("OLLAMA_URL", "http://localhost:11434"))
    llm_model: str = field(default_factory=lambda: os.getenv("WARDEN_LLM_MODEL", "qwen2.5:7b"))
    llm_timeout: float = field(default_factory=lambda: float(os.getenv("WARDEN_LLM_TIMEOUT", "300")))
    # max real LLM calls per engagement (cached answers are free)
    llm_budget: int = field(default_factory=lambda: int(os.getenv("WARDEN_LLM_BUDGET", "200")))
    # optional: route all scan traffic through the mitmproxy scope firewall
    proxy_url: str | None = field(default_factory=lambda: os.getenv("WARDEN_PROXY_URL") or None)
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("WARDEN_DATA_DIR", "./data")))
    max_upload_bytes: int = 5_000_000
    cors_origins: list[str] = field(default_factory=lambda: os.getenv(
        "WARDEN_CORS", "http://localhost:5173,http://127.0.0.1:5173").split(","))

    @property
    def active_scope_file(self) -> Path:
        return self.data_dir / "active_scope.json"


settings = Settings()

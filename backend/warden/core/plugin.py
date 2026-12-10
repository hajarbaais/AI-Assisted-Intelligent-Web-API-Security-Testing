"""Plugin contract - see docs/adr/0002-plugin-contract.md.

Every check is a Plugin. The runner (and from Sprint 4 the AI planner)
selects plugins only from their metadata. Plugins:
- receive a Context with a ScopedClient (never create their own client);
- return a PluginResult (findings + assets), they never write to the database;
- must not catch OutOfScopeError to retry another way.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, Field

from warden.core.http import ScopedClient

Severity = Literal["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class PluginMeta:
    id: str                         # "recon.http_probe" - unique, prefix = category family
    name: str
    category: str                   # a scope TestCategory: recon, web_vulns, api_vulns, ...
    intensity: str = "safe"         # safe | intrusive | destructive
    wstg: tuple[str, ...] = ()      # WSTG test IDs covered
    description: str = ""


class FindingOut(BaseModel):
    title: str
    severity: Severity
    url: str
    description: str
    status: Literal["verified", "probable", "rejected"] = "verified"
    remediation: str | None = None
    wstg: list[str] = Field(default_factory=list)
    cwe: list[int] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    evidence: list[dict] = Field(default_factory=list)   # [{request, response, note}]
    data: dict[str, Any] = Field(default_factory=dict)


class AssetOut(BaseModel):
    kind: Literal["host", "endpoint", "technology", "js_file", "path", "waf", "certificate", "subdomain",
                  "workflow"]  # workflow: until PluginResult.workflows (ADR-004 v2)
    value: str
    data: dict[str, Any] = Field(default_factory=dict)


class PluginResult(BaseModel):
    findings: list[FindingOut] = Field(default_factory=list)
    assets: list[AssetOut] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


@dataclass
class Target:
    base_url: str


@dataclass
class Context:
    scope: dict
    http: ScopedClient
    targets: list[Target]
    assets: list[AssetOut] = field(default_factory=list)    # knowledge shared between plugins
    log: Any = None                                          # callable(message, level="info")

    def assets_of(self, kind: str) -> list[AssetOut]:
        return [a for a in self.assets if a.kind == kind]


class Plugin(ABC):
    meta: ClassVar[PluginMeta]

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return True

    @abstractmethod
    def run(self, target: Target, ctx: Context) -> PluginResult: ...

    def verify(self, finding: FindingOut, ctx: Context) -> FindingOut:
        """Deterministic re-check of a candidate. Default: unchanged."""
        return finding


_REGISTRY: dict[str, type[Plugin]] = {}


def register(cls: type[Plugin]) -> type[Plugin]:
    if cls.meta.id in _REGISTRY and _REGISTRY[cls.meta.id] is not cls:
        raise ValueError(f"duplicate plugin id {cls.meta.id}")
    _REGISTRY[cls.meta.id] = cls
    return cls


def all_plugins() -> dict[str, type[Plugin]]:
    import warden.plugins  # noqa: F401  - importing the package registers every plugin
    return dict(_REGISTRY)

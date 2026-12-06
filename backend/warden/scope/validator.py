"""Scope validator - OWNED BY MEMBER A.

Interface used by the backend (do not change the signature without telling B):

    validate(data: dict, document_text: str | None) -> list[Issue]

Member B only provides the structural checks below so the pipeline works
end-to-end. Member A adds the security checks of section 1.3, step 3:
too-broad wildcards and CIDRs, public IPs, in/out-of-scope conflicts,
allowed/forbidden conflicts, dates in the past, rate limits, and values
that do not appear in the document.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

from pydantic import ValidationError

from .schema import Scope


@dataclass(frozen=True)
class Issue:
    level: Literal["error", "warning"]
    field: str
    message: str
    origin: str = "validator"

    def as_dict(self) -> dict:
        return asdict(self)


def validate(data: dict, document_text: str | None = None) -> list[Issue]:
    issues: list[Issue] = []
    try:
        Scope.model_validate(data)
    except ValidationError as exc:
        for err in exc.errors():
            field = ".".join(str(p) for p in err["loc"]) or "scope"
            issues.append(Issue("error", field, err["msg"]))
    ins = data.get("in_scope") or {}
    if not ins.get("domains") and not ins.get("ips"):
        issues.append(Issue("error", "in_scope", "no target defined"))
    if not (data.get("contacts") or {}).get("emergency"):
        issues.append(Issue("error", "contacts.emergency", "an emergency contact is mandatory"))
    # TODO(Member A): security checks (see module docstring)
    return issues


def has_errors(issues: list[Issue] | list[dict]) -> bool:
    return any((i["level"] if isinstance(i, dict) else i.level) == "error" for i in issues)

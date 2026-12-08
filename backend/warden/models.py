"""Database tables."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from warden.db import Base


def now() -> datetime:
    return datetime.now(timezone.utc)


class Engagement(Base):
    __tablename__ = "engagements"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    # new -> scope_review -> ready (approved scope) -> running
    status: Mapped[str] = mapped_column(String(30), default="new")
    current_scope_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ScopeDocument(Base):
    __tablename__ = "scope_documents"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    filename: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64))
    text: Mapped[str] = mapped_column(Text)
    hidden_text: Mapped[str] = mapped_column(Text, default="")   # text invisible to a human reader
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ScopeVersion(Base):
    __tablename__ = "scope_versions"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    document_id: Mapped[int] = mapped_column(ForeignKey("scope_documents.id"))
    version: Mapped[int] = mapped_column(Integer)
    # extracting -> draft -> approved (read-only) | failed | superseded
    status: Mapped[str] = mapped_column(String(20), default="extracting")
    data: Mapped[dict] = mapped_column(JSON, default=dict)        # the scope fields
    sources: Mapped[dict] = mapped_column(JSON, default=dict)     # field -> source sentence(s)
    issues: Mapped[list] = mapped_column(JSON, default=list)      # [{level, field, message, origin}]
    model: Mapped[str | None] = mapped_column(String(100), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    approved_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ScanRun(Base):
    __tablename__ = "scan_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    scope_version_id: Mapped[int] = mapped_column(ForeignKey("scope_versions.id"))
    kind: Mapped[str] = mapped_column(String(30), default="recon")
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued|running|done|failed|stopped
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("engagement_id", "kind", "value"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(30))
    value: Mapped[str] = mapped_column(String(2000))
    source: Mapped[str] = mapped_column(String(100))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"), nullable=True)
    plugin: Mapped[str] = mapped_column(String(100))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(10), default="verified")
    url: Mapped[str] = mapped_column(String(2000))
    description: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    wstg: Mapped[list] = mapped_column(JSON, default=list)
    cwe: Mapped[list] = mapped_column(JSON, default=list)
    owasp: Mapped[list] = mapped_column(JSON, default=list)
    evidence: Mapped[list] = mapped_column(JSON, default=list)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Event(Base):
    """Live log shown in the UI (streamed over WebSocket)."""
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), index=True)
    type: Mapped[str] = mapped_column(String(40))
    level: Mapped[str] = mapped_column(String(10), default="info")
    message: Mapped[str] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AuditEntry(Base):
    """Every outgoing request decision (allowed or blocked)."""
    __tablename__ = "audit_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), index=True)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"), nullable=True)
    plugin: Mapped[str] = mapped_column(String(100))
    method: Mapped[str] = mapped_column(String(10))
    url: Mapped[str] = mapped_column(String(2000))
    allowed: Mapped[bool] = mapped_column(Boolean)
    reason: Mapped[str] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class LLMCall(Base):
    """Every AI call (or cache hit / budget refusal), for cost and audit. Prompts are not stored."""
    __tablename__ = "llm_calls"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int | None] = mapped_column(ForeignKey("engagements.id"), nullable=True, index=True)
    purpose: Mapped[str] = mapped_column(String(50))            # scope_extraction, endpoint_classification...
    model: Mapped[str] = mapped_column(String(100))
    prompt_hash: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(10))             # ok | error | cached | budget
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    prompt_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    completion_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    chars_in: Mapped[int] = mapped_column(Integer, default=0)
    chars_out: Mapped[int] = mapped_column(Integer, default=0)
    response: Mapped[dict | None] = mapped_column(JSON, nullable=True)   # kept for the cache
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


# ---------------------------------------------------------------- application model (ADR-004)
class Endpoint(Base):
    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("engagement_id", "method", "host", "path_template", "operation"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), index=True)
    method: Mapped[str] = mapped_column(String(20))
    host: Mapped[str] = mapped_column(String(300))               # scheme://host:port
    path_template: Mapped[str] = mapped_column(String(1000))
    operation: Mapped[str] = mapped_column(String(200), default="")   # GraphQL operation, "" otherwise
    api_type: Mapped[str] = mapped_column(String(10), default="rest")
    sources: Mapped[list] = mapped_column(JSON, default=list)
    statuses: Mapped[list] = mapped_column(JSON, default=list)
    content_types: Mapped[list] = mapped_column(JSON, default=list)
    example_url: Mapped[str] = mapped_column(String(2000), default="")   # masked
    template_from_spec: Mapped[bool] = mapped_column(Boolean, default=False)
    auth_required: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    classification: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # categories, source, confidence, reason
    hits: Mapped[int] = mapped_column(Integer, default=0)
    first_run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Parameter(Base):
    __tablename__ = "parameters"
    __table_args__ = (UniqueConstraint("endpoint_id", "name", "location"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    location: Mapped[str] = mapped_column(String(20))
    type: Mapped[str] = mapped_column(String(20), default="unknown")
    required: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    examples: Mapped[list] = mapped_column(JSON, default=list)     # masked, at most 5
    data_object: Mapped[str | None] = mapped_column(String(100), nullable=True)   # Sprint 2 AI / human


class RoleAccess(Base):
    """One cell of the role matrix: endpoint x (role, account)."""
    __tablename__ = "role_access"
    __table_args__ = (UniqueConstraint("endpoint_id", "role", "account"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id"), index=True)
    role: Mapped[str] = mapped_column(String(50))
    account: Mapped[str] = mapped_column(String(100), default="")
    observed: Mapped[str] = mapped_column(String(12), default="unknown")   # allowed|denied|not_found|redirect|error|unknown
    status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    expected: Mapped[str | None] = mapped_column(String(10), nullable=True)  # allowed|denied (spec or human)
    expected_source: Mapped[str | None] = mapped_column(String(20), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Workflow(Base):
    __tablename__ = "workflows"
    __table_args__ = (UniqueConstraint("engagement_id", "name", "account"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    source: Mapped[str] = mapped_column(String(20), default="recorded")
    role: Mapped[str | None] = mapped_column(String(50), nullable=True)
    account: Mapped[str] = mapped_column(String(100), default="")
    steps: Mapped[list] = mapped_column(JSON, default=list)
    data: Mapped[dict] = mapped_column(JSON, default=dict)          # states, transitions, ...
    run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)

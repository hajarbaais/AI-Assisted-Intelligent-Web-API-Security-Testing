"""Phase 1 workflow: upload -> AI extraction -> checks -> human approval -> enforcement."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from warden.ai.gateway import gateway
from warden.ai.llm import LLMError
from warden.config import settings
from warden.events import emit
from warden.models import Engagement, ScopeDocument, ScopeVersion
from warden.scope import documents
from warden.scope.extraction import extract_scope
from warden.scope.schema import Scope
from warden.scope.validator import has_errors, validate


class ScopeError(Exception):
    pass


def _issue(level, field_, message, origin):
    return {"level": level, "field": field_, "message": message, "origin": origin}


def create_from_upload(s: Session, engagement: Engagement, filename: str, raw: bytes) -> ScopeVersion:
    doc = documents.extract(filename, raw)
    sd = ScopeDocument(engagement_id=engagement.id, filename=filename, sha256=doc.sha256,
                       text=doc.text, hidden_text=doc.hidden_text)
    s.add(sd)
    s.flush()
    n = s.scalar(select(func.count()).select_from(ScopeVersion)
                 .where(ScopeVersion.engagement_id == engagement.id)) or 0
    v = ScopeVersion(engagement_id=engagement.id, document_id=sd.id, version=n + 1, status="extracting",
                     issues=[_issue("warning", "document", w, "document") for w in doc.warnings])
    if doc.hidden_text:
        v.issues.append(_issue("error", "document",
                               f"hidden text found: '{doc.hidden_text[:300]}'", "document"))
    s.add(v)
    engagement.status = "scope_review"
    s.commit()
    emit(s, engagement.id, "scope.uploaded", f"Scope document '{filename}' uploaded (v{v.version})",
         sha256=doc.sha256)
    return v


def run_extraction(s: Session, version_id: int) -> ScopeVersion:
    v = s.get(ScopeVersion, version_id)
    sd = s.get(ScopeDocument, v.document_id)
    eng = s.get(Engagement, v.engagement_id)
    llm = gateway(s, eng.id, "scope_extraction")
    emit(s, eng.id, "scope.extracting", f"AI is reading the scope document (model {llm.model})")
    try:
        res = extract_scope(llm, sd.text, sd.hidden_text, engagement_name=eng.name)
    except LLMError as exc:
        v.status, v.error = "failed", str(exc)
        s.commit()
        emit(s, eng.id, "scope.failed", f"Extraction failed: {exc}", level="error")
        return v
    v.data, v.sources, v.model = res.data, res.sources, llm.model
    base = [i for i in v.issues if i["origin"] == "document"]
    v.issues = base + res.issues + [i.as_dict() for i in validate(res.data, sd.text)]
    v.status = "draft"
    s.commit()
    emit(s, eng.id, "scope.draft", f"Draft scope v{v.version} ready for review "
         f"({sum(i['level'] == 'error' for i in v.issues)} errors, "
         f"{sum(i['level'] == 'warning' for i in v.issues)} warnings)")
    return v


def update_draft(s: Session, v: ScopeVersion, data: dict) -> ScopeVersion:
    if v.status != "draft":
        raise ScopeError(f"version is '{v.status}', only a draft can be edited")
    sd = s.get(ScopeDocument, v.document_id)
    v.data = data
    kept = [i for i in v.issues if i["origin"] in ("document", "extraction")]
    v.issues = kept + [i.as_dict() for i in validate(data, sd.text)]
    s.commit()
    return v


def approve(s: Session, v: ScopeVersion, approved_by: str, acknowledge_warnings: bool = True) -> ScopeVersion:
    if v.status != "draft":
        raise ScopeError(f"version is '{v.status}', only a draft can be approved")
    if not approved_by.strip():
        raise ScopeError("approver name is required")
    sd = s.get(ScopeDocument, v.document_id)
    fresh = [i.as_dict() for i in validate(v.data, sd.text)]
    blocking = [i for i in fresh if i["level"] == "error"]
    # document-level errors (hidden text) must be explicitly resolved by re-uploading a clean document
    blocking += [i for i in v.issues if i["origin"] == "document" and i["level"] == "error"]
    if blocking:
        raise ScopeError("cannot approve, errors remain: " + "; ".join(
            f"{i['field']}: {i['message']}" for i in blocking[:5]))
    now = datetime.now(timezone.utc)
    final = dict(v.data, document_hash=f"sha256:{sd.sha256}", approved_by=approved_by.strip(),
                 approved_at=now.isoformat())
    Scope.model_validate(final)  # must be a complete, valid scope
    for other in s.scalars(select(ScopeVersion).where(ScopeVersion.engagement_id == v.engagement_id,
                                                      ScopeVersion.status == "approved")):
        other.status = "superseded"
    v.data, v.status, v.approved_by, v.approved_at = final, "approved", approved_by.strip(), now
    eng = s.get(Engagement, v.engagement_id)
    eng.current_scope_id, eng.status = v.id, "ready"
    s.commit()
    emit(s, eng.id, "scope.approved", f"Scope v{v.version} approved by {v.approved_by} - it is now read-only",
         document_hash=final["document_hash"])
    return v


def approved_scope(s: Session, engagement: Engagement) -> dict:
    if not engagement.current_scope_id:
        raise ScopeError("no approved scope for this engagement")
    v = s.get(ScopeVersion, engagement.current_scope_id)
    if v is None or v.status != "approved":
        raise ScopeError("current scope is not approved")
    return v.data


def publish_active_scope(scope: dict) -> None:
    """Write the scope the proxy firewall must enforce (it reloads on change)."""
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    tmp = settings.active_scope_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(scope), encoding="utf-8")
    tmp.replace(settings.active_scope_file)


def has_blocking(issues: list[dict]) -> bool:
    return has_errors(issues)

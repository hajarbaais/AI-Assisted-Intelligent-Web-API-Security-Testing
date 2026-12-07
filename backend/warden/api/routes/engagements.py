from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from warden.config import settings
from warden.db import get_session
from warden.events import emit, event_dict, iso
from warden.ai.gateway import usage_summary
from warden.models import Asset, AuditEntry, Engagement, Event, Finding, LLMCall, ScanRun, ScopeVersion
from warden.scope import service
from warden.scope.documents import UnsupportedDocument
from warden.worker.tasks import dispatch

router = APIRouter(prefix="/api", tags=["engagements"])


# ------------------------------------------------------------------ schemas
class EngagementIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class ScopeEdit(BaseModel):
    data: dict


class ApproveIn(BaseModel):
    approved_by: str = Field(min_length=1, max_length=100)


class ScanIn(BaseModel):
    kind: str = "recon"


def _eng(s: Session, eid: int) -> Engagement:
    e = s.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "engagement not found")
    return e


def _version(s: Session, vid: int) -> ScopeVersion:
    v = s.get(ScopeVersion, vid)
    if not v:
        raise HTTPException(404, "scope version not found")
    return v


def eng_out(e: Engagement) -> dict:
    return {"id": e.id, "name": e.name, "status": e.status, "current_scope_id": e.current_scope_id,
            "created_at": _iso(e.created_at)}


def version_out(v: ScopeVersion, s: Session) -> dict:
    from warden.models import ScopeDocument
    d = s.get(ScopeDocument, v.document_id)
    return {"id": v.id, "engagement_id": v.engagement_id, "version": v.version, "status": v.status,
            "data": v.data, "sources": v.sources, "issues": v.issues, "model": v.model, "error": v.error,
            "approved_by": v.approved_by, "approved_at": _iso(v.approved_at),
            "document": {"id": d.id, "filename": d.filename, "sha256": d.sha256,
                         "text": d.text, "hidden_text": d.hidden_text},
            "created_at": _iso(v.created_at)}


_iso = iso


# ------------------------------------------------------------------ engagements
@router.post("/engagements", status_code=201)
def create_engagement(body: EngagementIn, s: Session = Depends(get_session)):
    e = Engagement(name=body.name.strip())
    s.add(e)
    s.commit()
    emit(s, e.id, "engagement.created", f"Engagement '{e.name}' created")
    return eng_out(e)


@router.get("/engagements")
def list_engagements(s: Session = Depends(get_session)):
    return [eng_out(e) for e in s.scalars(select(Engagement).order_by(Engagement.id.desc()))]


@router.get("/engagements/{eid}")
def get_engagement(eid: int, s: Session = Depends(get_session)):
    return eng_out(_eng(s, eid))


# ------------------------------------------------------------------ scope
@router.post("/engagements/{eid}/scope/document", status_code=202)
async def upload_scope_document(eid: int, file: UploadFile = File(...), s: Session = Depends(get_session)):
    e = _eng(s, eid)
    raw = await file.read(settings.max_upload_bytes + 1)
    if len(raw) > settings.max_upload_bytes:
        raise HTTPException(413, "document too large (max 5 MB)")
    try:
        v = service.create_from_upload(s, e, file.filename or "document", raw)
    except UnsupportedDocument as exc:
        raise HTTPException(415, str(exc))
    except Exception as exc:
        raise HTTPException(422, f"could not read the document: {type(exc).__name__}")
    dispatch("extract_scope", v.id)
    return version_out(v, s)


@router.get("/engagements/{eid}/scope/versions")
def list_versions(eid: int, s: Session = Depends(get_session)):
    _eng(s, eid)
    vs = s.scalars(select(ScopeVersion).where(ScopeVersion.engagement_id == eid)
                   .order_by(ScopeVersion.version.desc()))
    return [version_out(v, s) for v in vs]


@router.get("/scope/{vid}")
def get_version(vid: int, s: Session = Depends(get_session)):
    return version_out(_version(s, vid), s)


@router.put("/scope/{vid}")
def edit_version(vid: int, body: ScopeEdit, s: Session = Depends(get_session)):
    v = _version(s, vid)
    try:
        service.update_draft(s, v, body.data)
    except service.ScopeError as exc:
        raise HTTPException(409, str(exc))
    return version_out(v, s)


@router.post("/scope/{vid}/approve")
def approve_version(vid: int, body: ApproveIn, s: Session = Depends(get_session)):
    v = _version(s, vid)
    try:
        service.approve(s, v, body.approved_by)
    except service.ScopeError as exc:
        raise HTTPException(409, str(exc))
    except ValueError as exc:  # pydantic validation of the final scope
        raise HTTPException(409, f"scope is incomplete: {exc}")
    return version_out(v, s)


# ------------------------------------------------------------------ scans
def run_out(r: ScanRun) -> dict:
    return {"id": r.id, "kind": r.kind, "status": r.status, "error": r.error,
            "scope_version_id": r.scope_version_id, "created_at": _iso(r.created_at),
            "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at)}


@router.post("/engagements/{eid}/scans", status_code=202)
def start_scan(eid: int, body: ScanIn, s: Session = Depends(get_session)):
    e = _eng(s, eid)
    if body.kind != "recon":
        raise HTTPException(400, "only 'recon' scans exist in Sprint 1")
    try:
        service.approved_scope(s, e)
    except service.ScopeError as exc:
        raise HTTPException(409, str(exc))
    if s.scalar(select(ScanRun).where(ScanRun.engagement_id == eid,
                                      ScanRun.status.in_(["queued", "running", "stopping"]))):
        raise HTTPException(409, "a scan is already running")
    r = ScanRun(engagement_id=eid, scope_version_id=e.current_scope_id, kind=body.kind)
    s.add(r)
    s.commit()
    dispatch("run_scan", r.id)
    return run_out(r)


@router.post("/scans/{rid}/stop")
def stop_scan(rid: int, s: Session = Depends(get_session)):
    r = s.get(ScanRun, rid)
    if not r:
        raise HTTPException(404, "scan not found")
    if r.status in ("queued", "running"):
        r.status = "stopping"
        s.commit()
    return run_out(r)


@router.get("/engagements/{eid}/scans")
def list_scans(eid: int, s: Session = Depends(get_session)):
    return [run_out(r) for r in s.scalars(select(ScanRun).where(ScanRun.engagement_id == eid)
                                          .order_by(ScanRun.id.desc()))]


@router.get("/engagements/{eid}/assets")
def list_assets(eid: int, s: Session = Depends(get_session)):
    return [{"id": a.id, "kind": a.kind, "value": a.value, "source": a.source, "data": a.data,
             "run_id": a.run_id} for a in s.scalars(select(Asset).where(Asset.engagement_id == eid))]


@router.get("/engagements/{eid}/findings")
def list_findings(eid: int, s: Session = Depends(get_session)):
    return [{"id": f.id, "plugin": f.plugin, "title": f.title, "severity": f.severity, "status": f.status,
             "url": f.url, "description": f.description, "remediation": f.remediation, "wstg": f.wstg,
             "cwe": f.cwe, "evidence": f.evidence, "run_id": f.run_id}
            for f in s.scalars(select(Finding).where(Finding.engagement_id == eid))]


@router.get("/engagements/{eid}/events")
def list_events(eid: int, after: int = 0, s: Session = Depends(get_session)):
    q = select(Event).where(Event.engagement_id == eid, Event.id > after).order_by(Event.id).limit(500)
    return [event_dict(ev) for ev in s.scalars(q)]


@router.get("/engagements/{eid}/audit")
def list_audit(eid: int, blocked_only: bool = False, s: Session = Depends(get_session)):
    q = select(AuditEntry).where(AuditEntry.engagement_id == eid)
    if blocked_only:
        q = q.where(AuditEntry.allowed.is_(False))
    return [{"id": a.id, "run_id": a.run_id, "plugin": a.plugin, "method": a.method, "url": a.url,
             "allowed": a.allowed, "reason": a.reason, "created_at": _iso(a.created_at)}
            for a in s.scalars(q.order_by(AuditEntry.id.desc()).limit(1000))]


@router.get("/engagements/{eid}/llm-calls")
def list_llm_calls(eid: int, s: Session = Depends(get_session)):
    _eng(s, eid)
    calls = [{"id": c.id, "purpose": c.purpose, "model": c.model, "status": c.status,
              "duration_ms": c.duration_ms, "prompt_tokens": c.prompt_tokens,
              "completion_tokens": c.completion_tokens, "chars_in": c.chars_in, "chars_out": c.chars_out,
              "prompt_hash": c.prompt_hash[:12], "error": c.error, "created_at": _iso(c.created_at)}
             for c in s.scalars(select(LLMCall).where(LLMCall.engagement_id == eid)
                                .order_by(LLMCall.id.desc()).limit(500))]
    return {"summary": usage_summary(s, eid), "calls": calls}

"""Application model API (ADR-004): endpoints, role matrix, workflows, AI classification."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from warden.ai.classify import CATEGORIES
from warden.appmodel import service
from warden.db import get_session
from warden.models import Endpoint, Engagement, RoleAccess
from warden.worker import tasks

router = APIRouter(prefix="/api", tags=["application model"])


class ClassificationIn(BaseModel):
    categories: list[str] = Field(min_length=1, max_length=len(CATEGORIES))
    note: str = Field(default="", max_length=300)


class ExpectedIn(BaseModel):
    expected: str | None = None     # allowed | denied | null (unknown)


def _eng(s: Session, eid: int) -> Engagement:
    e = s.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "engagement not found")
    return e


@router.get("/engagements/{eid}/endpoints")
def get_endpoints(eid: int, s: Session = Depends(get_session)):
    _eng(s, eid)
    return service.list_endpoints(s, eid)


@router.post("/engagements/{eid}/endpoints/classify", status_code=202)
def classify(eid: int, s: Session = Depends(get_session)):
    _eng(s, eid)
    tasks.dispatch("classify_endpoints", eid)
    return {"status": "queued"}


@router.put("/endpoints/{epid}/classification")
def put_classification(epid: int, body: ClassificationIn, s: Session = Depends(get_session)):
    e = s.get(Endpoint, epid)
    if not e:
        raise HTTPException(404, "endpoint not found")
    try:
        service.set_classification(s, e, body.categories, body.note)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"id": e.id, "classification": e.classification}


@router.put("/role-access/{cid}")
def put_expected(cid: int, body: ExpectedIn, s: Session = Depends(get_session)):
    c = s.get(RoleAccess, cid)
    if not c:
        raise HTTPException(404, "cell not found")
    try:
        service.set_expected(s, c, body.expected)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"id": c.id, "expected": c.expected, "expected_source": c.expected_source}


@router.get("/engagements/{eid}/role-matrix/suspicious")
def get_suspicious(eid: int, s: Session = Depends(get_session)):
    _eng(s, eid)
    return service.suspicious_cells(s, eid)


@router.get("/engagements/{eid}/workflows")
def get_workflows(eid: int, s: Session = Depends(get_session)):
    _eng(s, eid)
    return service.list_workflows(s, eid)

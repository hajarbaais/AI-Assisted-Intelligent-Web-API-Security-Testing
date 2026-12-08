"""Application model services used by the API and the worker."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from warden.ai.classify import classify_endpoints, human_override
from warden.ai.gateway import gateway
from warden.events import emit, iso
from warden.models import Endpoint, Parameter, RoleAccess, Workflow

EXPECTED = ("allowed", "denied")


def endpoint_dict(e: Endpoint, params: list[Parameter], cells: list[RoleAccess]) -> dict:
    return {
        "id": e.id, "method": e.method, "host": e.host, "path_template": e.path_template,
        "operation": e.operation or None, "api_type": e.api_type, "sources": e.sources, "statuses": e.statuses,
        "content_types": e.content_types, "example_url": e.example_url, "template_from_spec": e.template_from_spec,
        "auth_required": e.auth_required, "classification": e.classification, "hits": e.hits,
        "first_seen": iso(e.first_seen), "last_seen": iso(e.last_seen),
        "params": [{"id": p.id, "name": p.name, "location": p.location, "type": p.type, "required": p.required,
                    "examples": p.examples, "data_object": p.data_object} for p in params],
        "access": [{"id": c.id, "role": c.role, "account": c.account or None, "observed": c.observed,
                    "status": c.status, "expected": c.expected, "expected_source": c.expected_source}
                   for c in cells],
    }


def list_endpoints(s: Session, eid: int) -> list[dict]:
    eps = list(s.scalars(select(Endpoint).where(Endpoint.engagement_id == eid)
                         .order_by(Endpoint.host, Endpoint.path_template, Endpoint.method)))
    ids = [e.id for e in eps]
    params: dict[int, list[Parameter]] = {}
    cells: dict[int, list[RoleAccess]] = {}
    if ids:
        for p in s.scalars(select(Parameter).where(Parameter.endpoint_id.in_(ids)).order_by(Parameter.name)):
            params.setdefault(p.endpoint_id, []).append(p)
        for c in s.scalars(select(RoleAccess).where(RoleAccess.endpoint_id.in_(ids))
                           .order_by(RoleAccess.role, RoleAccess.account)):
            cells.setdefault(c.endpoint_id, []).append(c)
    return [endpoint_dict(e, params.get(e.id, []), cells.get(e.id, [])) for e in eps]


def classify_with_ai(s: Session, eid: int, only_unclassified: bool = True) -> dict:
    """LLM pass over endpoints the rules could not decide. Human corrections are kept."""
    eps = list(s.scalars(select(Endpoint).where(Endpoint.engagement_id == eid)))
    if only_unclassified:
        eps = [e for e in eps if not e.classification or e.classification.get("source") == "pending"]
    if not eps:
        emit(s, eid, "model.classified", "AI classification: nothing to classify")
        return {"classified": 0, "pending": 0}
    names: dict[int, list[str]] = {}
    for p in s.scalars(select(Parameter).where(Parameter.endpoint_id.in_([e.id for e in eps]))):
        names.setdefault(p.endpoint_id, []).append(p.name)
    items = [{"key": str(e.id), "method": e.method, "path_template": e.path_template, "operation": e.operation,
              "api_type": e.api_type, "params": names.get(e.id, []), "classification": e.classification}
             for e in eps]
    llm = gateway(s, eid, "endpoint_classification")
    emit(s, eid, "model.classifying", f"AI is classifying {len(items)} endpoints (model {llm.model})")
    out = classify_endpoints(items, llm)
    by_id = {e.id: e for e in eps}
    for key, cls in out.items():
        by_id[int(key)].classification = cls
    s.commit()
    pending = sum(1 for c in out.values() if c["source"] == "pending")
    emit(s, eid, "model.classified", f"AI classification done: {len(out) - pending} classified, {pending} pending",
         level="warning" if pending else "info")
    return {"classified": len(out) - pending, "pending": pending}


def set_classification(s: Session, e: Endpoint, categories: list[str], note: str = "") -> Endpoint:
    e.classification = human_override(categories, note)
    s.commit()
    return e


def set_expected(s: Session, cell: RoleAccess, expected: str | None) -> RoleAccess:
    if expected is not None and expected not in EXPECTED:
        raise ValueError(f"expected must be one of {EXPECTED} or null")
    cell.expected, cell.expected_source = expected, ("human" if expected else None)
    s.commit()
    return cell


def suspicious_cells(s: Session, eid: int) -> list[dict]:
    """observed = allowed but expected = denied: the starting points of the Sprint 4 access tests."""
    q = (select(RoleAccess, Endpoint).join(Endpoint, RoleAccess.endpoint_id == Endpoint.id)
         .where(Endpoint.engagement_id == eid, RoleAccess.observed == "allowed", RoleAccess.expected == "denied"))
    return [{"endpoint_id": e.id, "method": e.method, "path_template": e.path_template, "role": c.role,
             "account": c.account or None, "status": c.status} for c, e in s.execute(q)]


def list_workflows(s: Session, eid: int) -> list[dict]:
    return [{"id": w.id, "name": w.name, "source": w.source, "role": w.role, "account": w.account or None,
             "steps": w.steps, "data": w.data, "updated_at": iso(w.updated_at)}
            for w in s.scalars(select(Workflow).where(Workflow.engagement_id == eid).order_by(Workflow.name))]

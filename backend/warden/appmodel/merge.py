"""Merge plugin output (contract v2) into the application model tables.

- one row per (engagement, method, host, path_template, operation): new observations merge;
- templates: spec template (OpenAPI) > a known spec template matching the URL > normalize_path;
- secrets are masked before anything is stored (examples, URLs, workflow steps);
- rule-based classification is applied at once (free); the LLM pass is a separate task;
- a cell of the role matrix is written for every observation made with a session (role + status).

Bridge: until plugins return PluginResult.endpoints / .workflows, AssetOut(kind="endpoint")
and AssetOut(kind="workflow") carrying the ADR-004 shape are accepted too (from_assets()).
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from urllib.parse import urlsplit

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from warden.ai.classify import rule_categories
from warden.appmodel.normalize import collapse_cardinality, is_static, match_template, normalize_path
from warden.core.plugin import AssetOut, EndpointOut, WorkflowOut
from warden.core.secrets import is_sensitive_name, mask_url, mask_value
from warden.models import Endpoint, Parameter, RoleAccess, Workflow

log = logging.getLogger("warden.appmodel")

MAX_EXAMPLES = 5
GRAPHQL_METHODS = {"QUERY", "MUTATION", "SUBSCRIPTION"}


def now() -> datetime:
    return datetime.now(timezone.utc)


def access_from_status(status: int | None) -> str:
    if status is None:
        return "unknown"
    if status < 300:
        return "allowed"
    if status in (401, 403):
        return "denied"
    if status == 404:
        return "not_found"
    if status < 400:
        return "redirect"
    return "error"


def from_assets(assets: list[AssetOut]) -> tuple[list[EndpointOut], list[WorkflowOut], list[str]]:
    """Bridge for plugins that still send the ADR-004 shape inside AssetOut.data."""
    eps, wfs, errors = [], [], []
    for a in assets:
        if a.kind == "endpoint" and a.data.get("url") and a.data.get("source"):
            if a.data.get("in_scope") is False:
                continue
            try:
                eps.append(EndpointOut.model_validate(a.data))
            except ValidationError as exc:
                errors.append(f"endpoint '{a.value[:120]}' ignored: {exc.errors()[0]['msg']}")
        elif a.kind == "workflow" and a.data.get("name"):
            try:
                wfs.append(WorkflowOut.model_validate(a.data))
            except ValidationError as exc:
                errors.append(f"workflow '{a.value[:120]}' ignored: {exc.errors()[0]['msg']}")
    return eps, wfs, errors


class ModelMerger:
    """One per scan: keeps the spec templates of the engagement in memory."""

    def __init__(self, s: Session, engagement_id: int, run_id: int | None = None):
        self.s = s
        self.eid = engagement_id
        self.run_id = run_id
        self.spec_templates: dict[tuple[str, str], list[str]] = {}
        for host, method, tpl in s.execute(select(Endpoint.host, Endpoint.method, Endpoint.path_template)
                                           .where(Endpoint.engagement_id == engagement_id,
                                                  Endpoint.template_from_spec.is_(True))):
            self.spec_templates.setdefault((host, method), []).append(tpl)
        self.new_endpoints = 0

    # ------------------------------------------------------------ endpoints
    def _key(self, ep: EndpointOut) -> tuple[str, str, str, str, bool]:
        u = urlsplit(ep.url)
        host = f"{u.scheme}://{u.netloc.rsplit('@', 1)[-1]}".lower()
        method = ep.method.upper()
        operation = (ep.operation or "") if ep.api_type == "graphql" or method in GRAPHQL_METHODS else ""
        from_spec = False
        if ep.path_template and ep.source == "openapi":
            tpl, from_spec = ep.path_template.split("?", 1)[0], True
        else:
            known = self.spec_templates.get((host, method), [])
            tpl = match_template(u.path or "/", known) if known else None
            if tpl is None:
                tpl = ep.path_template.split("?", 1)[0] if ep.path_template else normalize_path(u.path or "/")
        return host, method, tpl or "/", operation[:200], from_spec

    def add_endpoint(self, ep: EndpointOut) -> Endpoint:
        host, method, tpl, operation, from_spec = self._key(ep)
        row = self.s.scalars(select(Endpoint).where(
            Endpoint.engagement_id == self.eid, Endpoint.method == method, Endpoint.host == host,
            Endpoint.path_template == tpl, Endpoint.operation == operation)).first()
        api_type = "page" if ep.api_type == "rest" and is_static(tpl) else ep.api_type
        if row is None:
            row = Endpoint(engagement_id=self.eid, method=method, host=host, path_template=tpl[:1000],
                           operation=operation, api_type=api_type, sources=[], statuses=[], content_types=[],
                           example_url=mask_url(ep.url)[:2000], template_from_spec=from_spec,
                           first_run_id=self.run_id, hits=0)
            self.s.add(row)
            self.s.flush()
            self.new_endpoints += 1
            if from_spec:
                self.spec_templates.setdefault((host, method), []).append(tpl)
        row.hits = (row.hits or 0) + 1
        row.last_seen = now()
        row.template_from_spec = row.template_from_spec or from_spec
        row.sources = sorted(set(row.sources or []) | {ep.source})
        if ep.status is not None:
            row.statuses = sorted(set(row.statuses or []) | {ep.status})
        if ep.content_type:
            ct = ep.content_type.split(";")[0].strip()[:100]
            row.content_types = sorted(set(row.content_types or []) | {ct})
        if ep.auth_required is not None:
            row.auth_required = ep.auth_required if row.auth_required is None else (row.auth_required or ep.auth_required)
        if row.api_type == "page" and api_type != "page":
            row.api_type = api_type

        for p in ep.params:
            self._add_param(row, p)
        if ep.role and (ep.status is not None or ep.access):
            self._add_access(row, ep)
        if not row.classification or row.classification.get("source") in (None, "rules", "pending"):
            self._rule_classify(row)
        return row

    def _add_param(self, row: Endpoint, p) -> None:
        prm = self.s.scalars(select(Parameter).where(Parameter.endpoint_id == row.id, Parameter.name == p.name[:200],
                                                     Parameter.location == p.location)).first()
        if prm is None:
            prm = Parameter(endpoint_id=row.id, name=p.name[:200], location=p.location, type=p.type,
                            required=p.required, examples=[])
            self.s.add(prm)
        if prm.type == "unknown" and p.type != "unknown":
            prm.type = p.type
        if p.required is not None:
            prm.required = bool(prm.required) or p.required
        if p.example is not None:
            ex = mask_value(p.name, str(p.example)[:200])
            if ex not in (prm.examples or []) and len(prm.examples or []) < MAX_EXAMPLES:
                prm.examples = [*(prm.examples or []), ex]

    def _add_access(self, row: Endpoint, ep: EndpointOut) -> None:
        account = (ep.account or "")[:100]
        role = ep.role[:50]
        cell = self.s.scalars(select(RoleAccess).where(RoleAccess.endpoint_id == row.id, RoleAccess.role == role,
                                                       RoleAccess.account == account)).first()
        if cell is None:
            cell = RoleAccess(endpoint_id=row.id, role=role, account=account)
            self.s.add(cell)
        observed = ep.access or access_from_status(ep.status)
        if observed != "unknown" or cell.observed == "unknown":
            cell.observed = observed
            cell.status = ep.status
        cell.updated_at = now()

    def _rule_classify(self, row: Endpoint) -> None:
        names = [p.name for p in self.s.scalars(select(Parameter).where(Parameter.endpoint_id == row.id))]
        cats = rule_categories(row.method, row.path_template, row.api_type, names)
        if cats:
            row.classification = {"categories": sorted(cats), "source": "rules", "confidence": 1.0,
                                  "reason": "matched path rules"}
        elif row.classification and row.classification.get("source") == "rules":
            row.classification = None

    # ------------------------------------------------------------ workflows
    def add_workflow(self, wf: WorkflowOut) -> Workflow:
        account = (wf.account or "")[:100]
        row = self.s.scalars(select(Workflow).where(Workflow.engagement_id == self.eid,
                                                    Workflow.name == wf.name[:200],
                                                    Workflow.account == account)).first()
        if row is None:
            row = Workflow(engagement_id=self.eid, name=wf.name[:200], account=account)
            self.s.add(row)
        row.source, row.role, row.run_id, row.updated_at = wf.source, wf.role, self.run_id, now()
        row.steps = [_mask_step(st) for st in wf.steps]
        extra = wf.model_dump(exclude={"name", "source", "steps", "role", "account"})
        row.data = _mask_obj(extra)
        self.s.flush()
        return row

    # ------------------------------------------------------------ end of scan
    def collapse(self, threshold: int = 5) -> int:
        """Cardinality rule over the whole engagement: /users/v1/name1..name8 -> /users/v1/{param}."""
        merged = 0
        rows = list(self.s.scalars(select(Endpoint).where(Endpoint.engagement_id == self.eid,
                                                          Endpoint.template_from_spec.is_(False))))
        groups: dict[tuple[str, str, str], list[Endpoint]] = {}
        for r in rows:
            groups.setdefault((r.host, r.method, r.operation), []).append(r)
        for (host, method, operation), eps in groups.items():
            mapping = collapse_cardinality([e.path_template for e in eps], threshold)
            for e in eps:
                new_tpl = mapping.get(e.path_template)
                if not new_tpl:
                    continue
                target = self.s.scalars(select(Endpoint).where(
                    Endpoint.engagement_id == self.eid, Endpoint.method == method, Endpoint.host == host,
                    Endpoint.path_template == new_tpl, Endpoint.operation == operation)).first()
                if target is None:
                    e.path_template = new_tpl
                    if not e.classification or e.classification.get("source") != "human":
                        self._rule_classify(e)
                    self.s.flush()
                    continue
                self._absorb(target, e)
                merged += 1
        return merged

    def _absorb(self, target: Endpoint, e: Endpoint) -> None:
        target.sources = sorted(set(target.sources or []) | set(e.sources or []))
        target.statuses = sorted(set(target.statuses or []) | set(e.statuses or []))
        target.content_types = sorted(set(target.content_types or []) | set(e.content_types or []))
        target.hits = (target.hits or 0) + (e.hits or 0)
        for p in list(self.s.scalars(select(Parameter).where(Parameter.endpoint_id == e.id))):
            dup = self.s.scalars(select(Parameter).where(Parameter.endpoint_id == target.id,
                                                         Parameter.name == p.name,
                                                         Parameter.location == p.location)).first()
            if dup is None:
                p.endpoint_id = target.id
            else:
                self.s.delete(p)
        for c in list(self.s.scalars(select(RoleAccess).where(RoleAccess.endpoint_id == e.id))):
            dup = self.s.scalars(select(RoleAccess).where(RoleAccess.endpoint_id == target.id,
                                                          RoleAccess.role == c.role,
                                                          RoleAccess.account == c.account)).first()
            if dup is None:
                c.endpoint_id = target.id
            else:
                if dup.observed == "unknown" or (c.observed == "allowed" and dup.observed != "allowed"):
                    dup.observed, dup.status = c.observed, c.status   # keep the most permissive observation
                self.s.delete(c)
        self.s.flush()
        self.s.delete(e)
        self.s.flush()


def _mask_obj(v):
    if isinstance(v, dict):
        return {k: ("***" if is_sensitive_name(str(k)) and not isinstance(x, (dict, list)) else _mask_obj(x))
                for k, x in v.items()}
    if isinstance(v, list):
        return [_mask_obj(x) for x in v]
    if isinstance(v, str):
        return mask_value("", v)
    return v


def _mask_step(step: dict) -> dict:
    step = _mask_obj(dict(step))
    if isinstance(step.get("url"), str):
        step["url"] = mask_url(step["url"])
    return step

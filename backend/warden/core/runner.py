"""Executes a scan run: loads the approved scope, runs the allowed plugins, stores results.

Called by the worker task. Sequential for now; the AI planner (Sprint 4)
will replace the fixed order with its own choices, using the same contract.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from warden.appmodel.merge import ModelMerger, from_assets
from warden.config import settings
from warden.core.http import OutOfScopeError, ScopedClient
from warden.core.plugin import Context, Target, all_plugins
from warden.core.secrets import mask_url
from warden.events import emit
from warden.models import Asset, AuditEntry, Engagement, Finding, ScanRun, ScopeVersion
from warden.scope.guard import ScopeGuard, split_pattern
from warden.scope.service import publish_active_scope
from warden.scope.schema import INTENSITY_ORDER

log = logging.getLogger("warden.runner")

KIND_CATEGORIES = {"recon": ["recon"]}


def targets_from_scope(scope: dict) -> list[Target]:
    """Base URLs to start from: explicit hosts and single IPs (wildcards/ranges need discovery)."""
    out: list[Target] = []
    entries = list(scope["in_scope"].get("domains", [])) + \
        [ip for ip in scope["in_scope"].get("ips", []) if "/" not in ip]
    for e in entries:
        host, port = split_pattern(e)
        if host.startswith("*."):
            continue
        h = f"[{host}]" if ":" in host else host
        if port in (None, 443):
            out.append(Target(f"https://{h}"))
            if port is None:
                out.append(Target(f"http://{h}"))
        else:
            out.append(Target(f"http://{h}:{port}"))
    return out


def run_scan(s: Session, run_id: int, transport: httpx.BaseTransport | None = None) -> ScanRun:
    run = s.get(ScanRun, run_id)
    eng = s.get(Engagement, run.engagement_id)
    sv = s.get(ScopeVersion, run.scope_version_id)
    if sv is None or sv.status != "approved":
        run.status, run.error = "failed", "scope is not approved"
        s.commit()
        return run
    scope = sv.data
    run.status, run.started_at = "running", datetime.now(timezone.utc)
    eng.status = "running"
    s.commit()
    publish_active_scope(scope)
    emit(s, eng.id, "scan.started", f"{run.kind} scan #{run.id} started on scope v{sv.version}")

    pending_audit: list[AuditEntry] = []

    def audit(plugin, method, url, allowed, reason):
        pending_audit.append(AuditEntry(engagement_id=eng.id, run_id=run.id, plugin=plugin,
                                        method=method, url=mask_url(url)[:2000], allowed=allowed,
                                        reason=reason[:300]))
        if not allowed:
            emit(s, eng.id, "scope.blocked", f"BLOCKED {method} {mask_url(url)} ({reason})", level="warning",
                 plugin=plugin)

    http = ScopedClient(ScopeGuard(scope), audit=audit, proxy=settings.proxy_url, transport=transport)
    ctx = Context(scope=scope, http=http, targets=targets_from_scope(scope),
                  log=lambda m, level="info": emit(s, eng.id, "scan.log", m, level=level))
    known_assets = {(a.kind, a.value) for a in s.scalars(select(Asset).where(Asset.engagement_id == eng.id))}
    categories = KIND_CATEGORIES.get(run.kind, [run.kind])
    allowed_cats = set(scope.get("allowed_tests", [])) - set(scope.get("forbidden_tests", []))
    max_int = INTENSITY_ORDER[scope.get("intensity", "safe")]
    n_f = n_a = 0
    merger = ModelMerger(s, eng.id, run.id)
    try:
        for pid, cls in all_plugins().items():
            s.refresh(run)
            if run.status == "stopping":
                http.stopped.set()
                emit(s, eng.id, "scan.stopped", "Scan stopped by operator", level="warning")
                break
            m = cls.meta
            if m.category not in categories:
                continue
            if m.category not in allowed_cats or INTENSITY_ORDER[m.intensity] > max_int:
                emit(s, eng.id, "plugin.skipped", f"{pid} skipped: not allowed by scope")
                continue
            plugin = cls()
            for t in ctx.targets:
                if not plugin.applies_to(t, ctx):
                    continue
                emit(s, eng.id, "plugin.started", f"{pid} -> {t.base_url}", plugin=pid)
                try:
                    res = plugin.run(t, ctx)
                except OutOfScopeError as exc:
                    emit(s, eng.id, "plugin.error", f"{pid}: {exc}", level="warning")
                    continue
                except Exception as exc:  # one broken plugin must not stop the scan
                    log.exception("plugin %s failed", pid)
                    emit(s, eng.id, "plugin.error", f"{pid} failed: {type(exc).__name__}: {exc}", level="error")
                    continue
                for a in res.assets:
                    ctx.assets.append(a)
                    if (a.kind, a.value) not in known_assets:
                        known_assets.add((a.kind, a.value))
                        s.add(Asset(engagement_id=eng.id, run_id=run.id, kind=a.kind, value=a.value[:2000],
                                    source=pid, data=a.data))
                        n_a += 1
                b_eps, b_wfs, b_err = from_assets(res.assets)      # bridge: ADR-004 shape inside AssetOut
                ctx.endpoints += res.endpoints
                ctx.workflows += res.workflows
                for ep in [*res.endpoints, *b_eps]:
                    merger.add_endpoint(ep)
                for wf in [*res.workflows, *b_wfs]:
                    merger.add_workflow(wf)
                res.errors += b_err
                for f in res.findings:
                    f = plugin.verify(f, ctx)
                    s.add(Finding(engagement_id=eng.id, run_id=run.id, plugin=pid, **f.model_dump()))
                    n_f += 1
                    emit(s, eng.id, "finding.new", f"[{f.severity.upper()}] {f.title} - {f.url}",
                         level="warning" if f.severity in ("high", "critical") else "info")
                for e in res.errors:
                    emit(s, eng.id, "plugin.error", f"{pid}: {e}", level="warning")
                s.add_all(pending_audit)
                pending_audit.clear()
                s.commit()
        merged = merger.collapse()
        n_ep = merger.new_endpoints - merged
        if merger.new_endpoints:
            emit(s, eng.id, "model.updated", f"Application model: {n_ep} new endpoints"
                 + (f" ({merged} grouped by the cardinality rule)" if merged else ""))
        run.status = "stopped" if run.status == "stopping" else "done"
    except Exception as exc:
        log.exception("scan failed")
        run.status, run.error = "failed", f"{type(exc).__name__}: {exc}"
    finally:
        http.close()
        s.add_all(pending_audit)
        run.finished_at = datetime.now(timezone.utc)
        eng.status = "ready"
        s.commit()
    blocked = s.query(AuditEntry).filter_by(run_id=run.id, allowed=False).count()
    emit(s, eng.id, "scan.finished", f"Scan #{run.id} {run.status}: {n_a} new assets, {n_f} findings, "
         f"{blocked} requests blocked by scope")
    return run

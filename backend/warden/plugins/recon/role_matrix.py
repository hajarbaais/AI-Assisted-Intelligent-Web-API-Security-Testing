"""Role matrix (Member A, Sprint 2) - observed access per endpoint and per role.

For every known in-scope GET endpoint (from js_harvest, openapi, exposed_files,
later the crawler), sends the request once per session (anonymous, each test
account of the scope) and records what was OBSERVED: HTTP status, size, and
whether a login seems required. This fills the `role_access` cells of ADR-004;
the "expected" side comes from the spec or a human, and the differences are
what Sprint 4 turns into BOLA/BFLA tests.

Safe by design: GET only, templated URLs ({id}) skipped unless an example value
is known, and URLs that could change state or end the session (logout, delete,
reset...) are never called.
"""
from __future__ import annotations

import re

import httpx

from warden.auth.sessions import sessions_for
from warden.core.http import OutOfScopeError
from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import is_live

UNSAFE = re.compile(r"logout|log-out|signout|sign-out|delete|remove|destroy|reset|revoke|deactivate|"
                    r"unsubscribe|createdb|drop|purge|wipe|shutdown|restart|kill", re.I)
STATIC = re.compile(r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|txt|xml)(\?|$)", re.I)
MAX_ENDPOINTS = 150


def _concrete(e: dict) -> str | None:
    """URL to call: templated params filled with their example, else None (skipped)."""
    url = e.get("url") or ""
    for p in e.get("params") or []:
        if p.get("location") == "path" and p.get("example"):
            url = url.replace("{" + p["name"] + "}", str(p["example"]))
    return None if "{" in url else url


def access(status: int) -> str:
    return "allowed" if status < 300 else "denied" if status in (401, 403) else \
        "not_found" if status == 404 else "redirect" if status < 400 else "error"


@register
class RoleMatrix(Plugin):
    meta = PluginMeta(id="recon.role_matrix", name="Role matrix (observed access per role)", category="recon",
                      wstg=("WSTG-ATHZ-02", "WSTG-ATHZ-04"),
                      description="Calls each known GET endpoint as anonymous and as each test account; "
                                  "records observed access for the role matrix.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return is_live(target, ctx)

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        mgr = sessions_for(target.base_url, ctx)
        res.errors += mgr.errors
        sessions = getattr(mgr, "active", mgr.sessions[:1])
        urls: dict[str, str] = {}
        for a in ctx.assets:
            if a.kind != "endpoint" or not a.data.get("in_scope", True):
                continue
            method = (a.data.get("method") or "GET").upper()
            url = _concrete(a.data) if a.data.get("url") else a.value.split(" ", 1)[-1].split("#")[0]
            if method != "GET" or not url or not url.startswith(target.base_url) or a.data.get("api_type") == "graphql":
                continue
            if UNSAFE.search(url) or STATIC.search(url):
                continue
            urls.setdefault(url, a.data.get("path_template") or url[len(target.base_url):])
        for url, template in list(urls.items())[:MAX_ENDPOINTS]:
            row = {}
            for s in sessions:
                try:
                    r = s.get(url, plugin=self.meta.id, follow=False, max_bytes=200_000)
                except (OutOfScopeError, httpx.HTTPError):
                    continue
                row[s.account or "anonymous"] = {"role": s.role, "status": r.status_code, "access": access(r.status_code),
                                                 "size": len(r.content)}
                res.assets.append(AssetOut(kind="endpoint", value=f"GET {url} as {s.account or 'anonymous'}", data={
                    "method": "GET", "url": url, "path_template": template, "api_type": "rest", "source": "traffic",
                    "params": [], "status": r.status_code, "content_type": r.headers.get("content-type"),
                    "role": s.role, "account": s.account, "auth_required": None, "access": access(r.status_code),
                    "in_scope": True}))
            anon = row.get("anonymous", {}).get("access")
            authed = [v["access"] for k, v in row.items() if k != "anonymous"]
            if anon == "denied" and "allowed" in authed:
                for a in res.assets[-len(row):]:
                    a.data["auth_required"] = True
            elif anon == "allowed":
                for a in res.assets[-len(row):]:
                    a.data["auth_required"] = False
        if ctx.log:
            ctx.log(f"{target.base_url}: role matrix {len(urls)} endpoints x {len(sessions)} sessions "
                    f"({', '.join(s.account or 'anonymous' for s in sessions)})")
        return res

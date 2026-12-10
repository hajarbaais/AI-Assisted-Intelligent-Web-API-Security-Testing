"""Member A - Sprint 2: SPA crawler. Skipped when Playwright/Chromium is not installed (e.g. CI)."""
import pytest
from werkzeug.wrappers import Response

from warden.core.plugin import all_plugins

pw = pytest.importorskip("playwright.sync_api")

from warden.plugins.recon.crawler import Crawler  # noqa: E402

from test_recon_part1 import make_ctx  # noqa: E402


def _chromium_ok():
    try:
        with pw.sync_playwright() as p:
            p.chromium.launch(headless=True).close()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _chromium_ok(), reason="Chromium for Playwright not installed")

SPA = """<!doctype html><html><head><title>Mini SPA</title>
<link rel="stylesheet" href="https://fonts.evil-cdn.example/font.css">
</head><body>
<nav><a href="#/products">Products</a> <a href="#/about">About</a> <a href="/api/logout">Log out</a></nav>
<div id="view"></div>
<button id="b1" onclick="fetch('/api/Products?q=apple')">Search apples</button>
<button onclick="fetch('/api/BasketItems', {method:'POST', headers:{'Content-Type':'application/json'},
  body: JSON.stringify({ProductId: 1, quantity: 2})})">Add to basket</button>
<button onclick="fetch('/api/Users/1', {method:'DELETE'})">Delete account</button>
<form action="/search" method="get"><input name="q"><input type="submit"></form>
<script>
  function route() {
    const r = location.hash;
    if (r === '#/products') fetch('/api/Products');
    if (r === '#/about') { fetch('/rest/admin/application-configuration'); fetch('https://analytics.evil.example/t'); }
  }
  window.addEventListener('hashchange', route); route();
  fetch('/rest/version');
</script></body></html>"""


def _app(request):
    if request.path == "/":
        return Response(SPA, content_type="text/html")
    if request.path.startswith(("/api/", "/rest/", "/search")):
        return Response('{"ok": true}', content_type="application/json")
    return Response("nf", status=404)


def test_crawler_records_endpoints_and_never_leaves_scope(httpserver):
    httpserver.expect_request("").respond_with_handler(_app)
    ctx, t = make_ctx(httpserver.port)
    ctx.scope = dict(ctx.scope, intensity="safe")
    ctx.http.guard._excluded.append("/rest/admin/application-configuration")
    res = Crawler().run(t, ctx)
    assert not res.errors, res.errors
    eps = {(a.data["method"], a.data["url"].replace(t.base_url, "")): a.data for a in res.assets}
    assert ("GET", "/rest/version") in eps and ("GET", "/api/Products") in eps          # XHR on load / hash route
    assert ("GET", "/api/Products?q=apple") in eps                                       # safe click
    post = eps[("POST", "/api/BasketItems")]
    assert post["sent"] is False and {p["name"] for p in post["params"]} == {"ProductId", "quantity"}
    assert ("GET", "/search") in eps and eps[("GET", "/search")]["params"][0]["name"] == "q"   # GET form found
    assert all(a.data["role"] == "anonymous" for a in res.assets)

    paths = [req.path for req, _ in httpserver.log]
    assert "/api/BasketItems" not in paths                 # POST recorded, never sent (safe mode)
    assert "/api/logout" not in paths and "/api/Users/1" not in paths   # unsafe link/button never used
    assert "/rest/admin/application-configuration" not in paths        # excluded path never sent
    blocked = [a for a in ctx.audit if a[3] is False]
    assert any("evil-cdn.example" in a[2] for a in blocked)             # third-party font blocked + audited
    assert any("analytics.evil.example" in a[2] for a in blocked)
    assert any("application-configuration" in a[2] for a in blocked)
    allowed = [a for a in ctx.audit if a[3] is True]
    assert allowed and all(a[0] == "recon.crawler" for a in allowed)    # browser traffic went through ScopedClient


def test_crawler_runs_before_role_matrix():
    order = list(all_plugins())
    assert order.index("recon.crawler") < order.index("recon.role_matrix")


def test_intrusive_scope_sends_post_but_never_destructive_clicks(httpserver):
    httpserver.expect_request("").respond_with_handler(_app)
    ctx, t = make_ctx(httpserver.port)
    assert ctx.scope["intensity"] == "intrusive"
    res = Crawler().run(t, ctx)
    eps = {(a.data["method"], a.data["url"].replace(t.base_url, "")): a.data for a in res.assets}
    assert eps[("POST", "/api/BasketItems")]["sent"] is True and eps[("POST", "/api/BasketItems")]["status"] == 200
    paths = [req.path for req, _ in httpserver.log]
    assert "/api/BasketItems" in paths
    assert "/api/Users/1" not in paths and "/api/logout" not in paths


def test_websocket_decision_is_audited():
    # WebSockets must appear in the audit trail whether allowed or blocked,
    # and the kill switch must stop an otherwise-allowed one.
    from warden.core.http import ScopedClient
    from warden.scope.guard import ScopeGuard
    from warden.plugins.recon.crawler import _audit_websocket
    from conftest import lab_scope

    audit = []
    scope = lab_scope(in_scope={"domains": ["localhost:3000"], "ips": [], "paths_excluded": []})
    http = ScopedClient(ScopeGuard(scope), audit=lambda *a: audit.append(a))

    assert _audit_websocket(http, "recon.crawler", "ws://localhost:3000/socket.io/") is True
    assert _audit_websocket(http, "recon.crawler", "ws://evil.example/x") is False
    http.stopped.set()
    assert _audit_websocket(http, "recon.crawler", "ws://localhost:3000/socket.io/") is False

    flags = [(a[1], a[3]) for a in audit]          # (method, allowed)
    assert ("WS", True) in flags and ("WS", False) in flags
    assert all(a[1] == "WS" for a in audit)

"""Member A - Sprint 3: XSS plugin (reflected, DOM-based, stored), proven by a real browser."""
import httpx
import pytest
from markupsafe import escape
from werkzeug.wrappers import Response

from warden.core.http import ScopedClient
from warden.core.plugin import Context, Target, all_plugins
from warden.plugins.web.xss import SIG_PREFIX, Xss, _payload
from warden.scope.guard import ScopeGuard

from conftest import lab_scope
from test_attack_base import ep
from test_recon_part1 import make_ctx


def _chromium_ok():
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            p.chromium.launch(headless=True).close()
        return True
    except Exception:
        return False


BROWSER = _chromium_ok()
needs_browser = pytest.mark.skipif(not BROWSER, reason="Chromium for Playwright not installed")


def test_xss_registered_intrusive():
    p = all_plugins()["web.xss"]
    assert p.meta.category == "web_vulns" and p.meta.intensity == "intrusive"
    assert p.meta.wstg == ("WSTG-INPV-01", "WSTG-CLNT-01")


def _echo_raw(request):
    return Response("<html><body>Hello " + request.args.get("q", "") + "</body></html>",
                    content_type="text/html")


def _echo_encoded(request):
    return Response("<html><body>Hello " + str(escape(request.args.get("q", ""))) + "</body></html>",
                    content_type="text/html")


@needs_browser
def test_reflected_server_side_is_verified(httpserver):
    httpserver.expect_request("/echo", method="GET").respond_with_handler(_echo_raw)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/echo",
                     [{"name": "q", "location": "query", "type": "string"}], api_type="page")]
    res = Xss().run(t, ctx)
    f = next(f for f in res.findings if f.data["kind"] == "reflected")
    assert f.status == "verified" and f.severity == "high" and 79 in f.cwe
    assert SIG_PREFIX in f.evidence[0]["note"] or "VERIFIED" in f.evidence[0]["note"]


def test_encoded_reflection_is_not_verified(httpserver):
    httpserver.expect_request("/echo", method="GET").respond_with_handler(_echo_encoded)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/echo",
                     [{"name": "q", "location": "query", "type": "string"}], api_type="page")]
    res = Xss().run(t, ctx)
    assert not any(f.status == "verified" for f in res.findings)


def test_reflected_without_browser_is_probable(httpserver, monkeypatch):
    httpserver.expect_request("/echo", method="GET").respond_with_handler(_echo_raw)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/echo",
                     [{"name": "q", "location": "query", "type": "string"}])]
    monkeypatch.setattr(Xss, "_ensure_browser", lambda self: None)   # no browser available
    res = Xss().run(t, ctx)
    f = next(f for f in res.findings if f.data["kind"] == "reflected")
    assert f.status == "probable"
    assert f.data["payload"] == _payload(f.data["token"])


@needs_browser
def test_stored_xss_is_verified(httpserver):
    store = []

    def comments(request):
        store.append(request.form.get("text", ""))
        return Response("thanks")

    def page(request):
        return Response("<html><body>" + " ".join(store) + "</body></html>", content_type="text/html")

    httpserver.expect_request("/comments", method="POST").respond_with_handler(comments)
    httpserver.expect_request("/page", method="GET").respond_with_handler(page)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [
        ep("POST", t.base_url + "/comments", [{"name": "text", "location": "body", "type": "string"}]),
        ep("GET", t.base_url + "/page", []),
    ]
    res = Xss().run(t, ctx)
    assert any(f.data["kind"] == "stored" and f.status == "verified" for f in res.findings)


@needs_browser
def test_live_juiceshop_dom_xss():
    try:
        if httpx.get("http://localhost:3000/", timeout=4).status_code != 200:
            pytest.skip("Juice Shop not up")
    except Exception:
        pytest.skip("Juice Shop not reachable")
    scope = lab_scope(in_scope={"domains": ["localhost:3000"], "ips": [], "paths_excluded": []})
    http = ScopedClient(ScopeGuard(scope))
    t = Target("http://localhost:3000")
    ctx = Context(scope=scope, http=http, targets=[t])
    ctx.assets = [ep("GET", "http://localhost:3000/#/search",
                     [{"name": "q", "location": "query", "type": "string"}], api_type="page")]
    res = Xss().run(t, ctx)
    assert any(f.data["kind"] == "DOM-based reflected" and f.status == "verified" for f in res.findings), \
        [(f.data["kind"], f.status) for f in res.findings]

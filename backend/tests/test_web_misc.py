"""Member A - Sprint 3: open redirect, path traversal, command injection, SSRF, CORS."""
import re

import httpx
import pytest
from werkzeug.wrappers import Response

from warden.core.http import ScopedClient
from warden.core.plugin import Context, Target, all_plugins
from warden.plugins.web.cors import Cors
from warden.plugins.web.web_injection import Cmdi, OpenRedirect, PathTraversal, Ssrf
from warden.scope.guard import ScopeGuard

from conftest import lab_scope
from test_attack_base import ep
from test_recon_part1 import make_ctx


def test_all_registered():
    ids = set(all_plugins())
    assert {"web.open_redirect", "web.path_traversal", "web.cmdi", "web.ssrf", "web.cors"} <= ids


# ---------------- open redirect
def test_open_redirect_verified(httpserver):
    def h(r):
        v = r.args.get("redirect", "")
        if "warden-evil.example" in v:
            return Response("", status=302, headers={"Location": v})
        return Response("home")
    httpserver.expect_request("/go", method="GET").respond_with_handler(h)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/go", [{"name": "redirect", "location": "query", "type": "string"}])]
    res = OpenRedirect().run(t, ctx)
    assert res.findings and res.findings[0].status == "verified" and 601 in res.findings[0].cwe


def test_open_redirect_safe_param_ignored(httpserver):
    httpserver.expect_request("/go", method="GET").respond_with_handler(lambda r: Response("ok"))
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/go", [{"name": "comment", "location": "query", "type": "string"}])]
    assert OpenRedirect().run(t, ctx).findings == []     # 'comment' is not a redirect-like name


# ---------------- path traversal
def test_path_traversal_verified(httpserver):
    def h(r):
        v = r.args.get("file", "")
        if "etc/passwd" in v:
            return Response("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
        return Response("not found", status=404)
    httpserver.expect_request("/download", method="GET").respond_with_handler(h)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/download", [{"name": "file", "location": "query", "type": "string"}])]
    res = PathTraversal().run(t, ctx)
    assert res.findings and res.findings[0].status == "verified" and res.findings[0].data["file"] == "/etc/passwd"


# ---------------- command injection
def test_cmdi_inband_verified(httpserver):
    rx = re.compile(r"expr (\d+) \+ (\d+)")

    def h(r):
        m = rx.search(r.args.get("host", ""))
        return Response(str(int(m.group(1)) + int(m.group(2))) if m else "pong")
    httpserver.expect_request("/ping", method="GET").respond_with_handler(h)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/ping", [{"name": "host", "location": "query", "type": "string"}])]
    res = Cmdi().run(t, ctx)
    assert res.findings and res.findings[0].data["technique"] == "in-band" and 78 in res.findings[0].cwe


def test_cmdi_blind_oast_verified(httpserver):
    rx = re.compile(r"https?://[^\s'\"`)]+")

    def h(r):
        v = r.args.get("host", "")
        if "curl" in v or "wget" in v:
            m = rx.search(v)
            if m:
                try:
                    httpx.get(m.group(0), timeout=3)      # simulate the shell running curl
                except Exception:
                    pass
        return Response("pong")                            # never leaks output -> only OAST can prove it
    httpserver.expect_request("/ping", method="GET").respond_with_handler(h)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/ping", [{"name": "host", "location": "query", "type": "string"}])]
    res = Cmdi().run(t, ctx)
    assert res.findings and res.findings[0].data["technique"] == "blind (OAST)"


# ---------------- SSRF
def test_ssrf_blind_oast_verified(httpserver):
    rx = re.compile(r"https?://[^\s'\"`)]+")

    def h(r):
        v = r.args.get("url", "")
        m = rx.search(v)
        if m:
            try:
                httpx.get(m.group(0), timeout=3)          # the server fetches the attacker URL
            except Exception:
                pass
        return Response("done")
    httpserver.expect_request("/fetch", method="GET").respond_with_handler(h)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/fetch", [{"name": "url", "location": "query", "type": "string"}])]
    res = Ssrf().run(t, ctx)
    assert res.findings and res.findings[0].data["technique"] == "blind (OAST)" and 918 in res.findings[0].cwe


# ---------------- CORS
def test_cors_reflects_origin_with_creds_is_critical(httpserver):
    def h(r):
        origin = r.headers.get("Origin", "")
        return Response("{}", headers={"Access-Control-Allow-Origin": origin,
                                       "Access-Control-Allow-Credentials": "true"})
    httpserver.expect_request("/", method="GET").respond_with_handler(h)
    ctx, t = make_ctx(httpserver.port)
    res = Cors().run(t, ctx)
    assert res.findings and res.findings[0].severity == "critical"


def test_cors_no_header_no_finding(httpserver):
    httpserver.expect_request("/", method="GET").respond_with_handler(lambda r: Response("ok"))
    ctx, t = make_ctx(httpserver.port)
    assert Cors().run(t, ctx).findings == []


def test_live_juiceshop_cors():
    try:
        if httpx.get("http://localhost:3000/", timeout=4).status_code != 200:
            pytest.skip("Juice Shop not up")
    except Exception:
        pytest.skip("Juice Shop not reachable")
    scope = lab_scope(in_scope={"domains": ["localhost:3000"], "ips": [], "paths_excluded": []})
    http = ScopedClient(ScopeGuard(scope))
    t = Target("http://localhost:3000")
    ctx = Context(scope=scope, http=http, targets=[t])
    ctx.assets = [ep("GET", "http://localhost:3000/rest/admin/application-version", [])]
    res = Cors().run(t, ctx)
    assert res.findings, "expected a CORS finding (Juice Shop returns Access-Control-Allow-Origin: *)"
    assert res.findings[0].data["acao"] == "*"

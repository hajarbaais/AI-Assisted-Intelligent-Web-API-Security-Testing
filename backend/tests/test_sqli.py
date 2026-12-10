"""Member A - Sprint 3: SQL injection plugin (error-based, boolean-blind, time-based)."""
import time as _time

import httpx
import pytest
from werkzeug.wrappers import Response

from warden.core.http import ScopedClient
from warden.core.plugin import Context, Target, all_plugins
from warden.plugins.web.sqli import Sqli
from warden.scope.guard import ScopeGuard

from conftest import lab_scope
from test_attack_base import ep
from test_recon_part1 import make_ctx


def test_sqli_registered_intrusive():
    p = all_plugins()["web.sqli"]
    assert p.meta.category == "web_vulns" and p.meta.intensity == "intrusive"
    assert p.meta.wstg == ("WSTG-INPV-05",)


def test_error_based_is_verified(httpserver):
    def h(r):
        v = r.args.get("q", "")
        if "'" in v or '"' in v:
            return Response("sqlite3.OperationalError: unrecognized token", status=500)
        return Response("ok")
    httpserver.expect_request("/u", method="GET").respond_with_handler(h)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/u", [{"name": "q", "location": "query", "type": "string"}])]
    res = Sqli().run(t, ctx)
    f = res.findings[0]
    assert f.status == "verified" and f.data["technique"] == "error-based" and 89 in f.cwe


def test_boolean_blind_is_verified(httpserver):
    def h(r):
        v = r.args.get("q", "")
        if "OR '1'='1" in v or 'OR "1"="1' in v or "OR 1=1" in v:
            return Response("<rows>" + "x" * 500 + "</rows>", status=200, content_type="text/html")
        return Response("no results", status=404)
    httpserver.expect_request("/u", method="GET").respond_with_handler(h)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/u", [{"name": "q", "location": "query", "type": "string"}])]
    res = Sqli().run(t, ctx)
    f = res.findings[0]
    assert f.status == "verified" and f.data["technique"].startswith("boolean-blind")


def test_time_based_is_verified(httpserver):
    def h(r):
        v = r.args.get("q", "").upper()
        if "SLEEP(" in v or "PG_SLEEP(" in v or "WAITFOR" in v:
            _time.sleep(2.5)
        return Response("ok", status=200)       # never errors, never differs -> only timing can prove it
    httpserver.expect_request("/u", method="GET").respond_with_handler(h)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/u", [{"name": "q", "location": "query", "type": "string"}])]
    res = Sqli().run(t, ctx)
    assert res.findings and res.findings[0].data["technique"].startswith("time-based")


def test_clean_param_no_finding(httpserver):
    httpserver.expect_request("/u", method="GET").respond_with_handler(
        lambda r: Response("stable page " + "y" * 300, status=200, content_type="text/html"))
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/u", [{"name": "q", "location": "query", "type": "string"}])]
    res = Sqli().run(t, ctx)
    assert res.findings == []


def test_live_vampi_sqli():
    try:
        httpx.get("http://localhost:5002/createdb", timeout=5)
        if httpx.get("http://localhost:5002/users/v1", timeout=5).status_code != 200:
            pytest.skip("VAmPI not up")
    except Exception:
        pytest.skip("VAmPI not reachable")
    scope = lab_scope(in_scope={"domains": ["localhost:5002"], "ips": [], "paths_excluded": []})
    http = ScopedClient(ScopeGuard(scope))
    t = Target("http://localhost:5002")
    ctx = Context(scope=scope, http=http, targets=[t])
    ctx.assets = [ep("GET", "http://localhost:5002/users/v1/{username}",
                     [{"name": "username", "location": "path", "type": "string"}],
                     path_template="/users/v1/{username}")]
    res = Sqli().run(t, ctx)
    assert any(f.status == "verified" and f.data["technique"] in ("error-based",) or
               f.data["technique"].startswith("boolean-blind") for f in res.findings), \
        [(f.data["technique"], f.status) for f in res.findings]

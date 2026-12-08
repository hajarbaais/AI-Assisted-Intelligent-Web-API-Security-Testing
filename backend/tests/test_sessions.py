"""Member A - Sprint 2: multi-role sessions, login recipes, keep-alive, role matrix."""
import base64
import json
import time

import httpx
import pytest
from werkzeug.wrappers import Response

from warden.auth.sessions import LoginError, SessionManager, jwt_exp, json_path, load_credentials
from warden.core.http import ScopedClient
from warden.core.plugin import AssetOut
from warden.plugins.recon._common import evidence
from warden.plugins.recon.role_matrix import RoleMatrix
from warden.scope.guard import ScopeGuard

from conftest import lab_scope
from test_recon_part1 import make_ctx

ACCOUNTS = [{"role": "user", "id": "alice"}, {"role": "user", "id": "bob"}, {"role": "admin", "id": "admin1"}]
USERS = {"alice@lab": ("pw-a", "user"), "bob@lab": ("pw-b", "user"), "admin@lab": ("pw-adm", "admin")}


def make_jwt(sub: str, exp: float, jti: int = 0) -> str:
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{b64({'alg': 'none'})}.{b64({'sub': sub, 'exp': int(exp), 'jti': jti})}.sig"


class FakeApp:
    """JSON-login API with JWT, a form-login area with CSRF, and an admin-only page."""

    def __init__(self, ttl=3600):
        self.ttl, self.logins, self.revoked = ttl, 0, set()

    def user_of(self, request):
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            tok = auth[7:]
            if tok in self.revoked:
                return None
            try:
                payload = json.loads(base64.urlsafe_b64decode(tok.split(".")[1] + "=="))
            except Exception:
                return None
            return payload["sub"] if payload["exp"] > time.time() else None
        return request.cookies.get("sid", "").removeprefix("session-") or None

    def __call__(self, request):
        p = request.path
        if p == "/" or p == "/public":
            return Response("public page")
        if p == "/api/login":
            body = json.loads(request.data)
            pw, _ = USERS.get(body.get("email"), (None, None))
            if pw != body.get("password"):
                return Response(json.dumps({"error": "bad"}), status=401, content_type="application/json")
            self.logins += 1
            return Response(json.dumps({"authentication": {"token": make_jwt(body["email"], time.time() + self.ttl, self.logins)}}),
                            content_type="application/json")
        if p == "/login" and request.method == "GET":
            return Response('<form><input type="hidden" name="csrf_token" value="tok123"></form>',
                            content_type="text/html", headers={"Set-Cookie": "pre=1; Path=/"})
        if p == "/login":
            if request.form.get("csrf_token") != "tok123" or request.cookies.get("pre") != "1":
                return Response("csrf failed", status=403)
            u = request.form.get("username")
            if USERS.get(u, (None,))[0] != request.form.get("password"):
                return Response("Invalid credentials", status=200)
            self.logins += 1
            return Response("", status=302, headers={"Location": "/me", "Set-Cookie": f"sid=session-{u}; Path=/"})
        user = self.user_of(request)
        if p == "/me":
            return Response(json.dumps({"email": user}), content_type="application/json") if user else \
                Response("login required", status=401)
        if p == "/admin/stats":
            if not user:
                return Response("", status=401)
            return Response("stats") if USERS.get(user, (0, ""))[1] == "admin" else Response("", status=403)
        if p == "/api/key-only":
            return Response("ok") if request.headers.get("X-API-Key") == "k-123" else Response("", status=401)
        return Response("nf", status=404)


def creds(port, recipe_type="json"):
    recipes = {
        "json": {"type": "json", "url": "/api/login", "body": {"email": "{username}", "password": "{password}"},
                 "token": "authentication.token"},
        "form": {"type": "form", "page": "/login", "url": "/login", "fail_contains": "Invalid credentials"},
    }
    return {"lab": {"match": f"localhost:{port}", "recipe": recipes[recipe_type],
                    "check": {"url": "/me", "expect_contains": "@lab"},
                    "accounts": {"alice": {"username": "alice@lab", "password": "pw-a"},
                                 "bob": {"username": "bob@lab", "password": "pw-b"},
                                 "admin1": {"username": "admin@lab", "password": "pw-adm"}}}}


def manager(port, recipe_type="json", clock=time.time, accounts=ACCOUNTS):
    scope = lab_scope(in_scope={"domains": [f"localhost:{port}"], "ips": [], "paths_excluded": []},
                      accounts=accounts)
    audit = []
    http = ScopedClient(ScopeGuard(scope), audit=lambda *a: audit.append(a))
    return SessionManager(scope, http, f"http://localhost:{port}", creds(port, recipe_type), clock=clock), audit


def test_helpers():
    assert json_path({"a": {"b": [{"t": "x"}]}}, "a.b.0.t") == "x" and json_path({}, "a.b") is None
    assert jwt_exp(make_jwt("u", 1999999999)) == 1999999999 and jwt_exp("not-a-jwt") is None


def test_json_login_one_session_per_account(httpserver):
    app = FakeApp()
    httpserver.expect_request("").respond_with_handler(app)
    mgr, audit = manager(httpserver.port)
    active = mgr.login_all()
    assert [s.account for s in active] == [None, "alice", "bob", "admin1"]
    assert [s.role for s in active] == ["anonymous", "user", "user", "admin"]
    url = httpserver.url_for("/admin/stats")
    assert [s.get(url).status_code for s in active] == [401, 403, 403, 200]
    assert json.loads(active[1].get(httpserver.url_for("/me")).text)["email"] == "alice@lab"
    assert all("pw-" not in a[2] for a in audit)                      # passwords never in the audit log


def test_form_login_with_csrf_and_isolated_cookies(httpserver):
    app = FakeApp()
    httpserver.expect_request("").respond_with_handler(app)
    mgr, _ = manager(httpserver.port, "form")
    alice, bob = mgr.login_all()[1:3]
    me = httpserver.url_for("/me")
    assert json.loads(alice.get(me).text)["email"] == "alice@lab"
    assert json.loads(bob.get(me).text)["email"] == "bob@lab"         # cookies never mixed
    assert alice.jar.get("sid") == "session-alice@lab" and bob.jar.get("sid") == "session-bob@lab"
    assert mgr.sessions[0].get(me).status_code == 401                 # anonymous has no cookie


def test_wrong_password_and_missing_credentials(httpserver):
    httpserver.expect_request("").respond_with_handler(FakeApp())
    mgr, _ = manager(httpserver.port, accounts=ACCOUNTS + [{"role": "user", "id": "carol"}])
    mgr.sessions[1].secrets["password"] = "wrong"
    active = mgr.login_all()
    assert [s.account for s in active] == [None, "bob", "admin1"]
    assert any("carol" in e for e in mgr.errors) and any("alice" in e for e in mgr.errors)
    assert not any("wrong" in e for e in mgr.errors)                  # secrets not echoed in errors


def test_token_renewed_before_expiry(httpserver):
    """30-minute scan simulated with a fake clock: the JWT lives 10 min, renewed automatically."""
    app = FakeApp(ttl=600)
    httpserver.expect_request("").respond_with_handler(app)
    now = [time.time()]
    mgr, _ = manager(httpserver.port, clock=lambda: now[0], accounts=ACCOUNTS[:1])
    alice = mgr.login_all()[1]
    for minute in range(0, 31, 5):
        now[0] = time.time() + minute * 60
        assert alice.request("GET", httpserver.url_for("/public")).status_code == 200
    assert alice.logins >= 3                                          # renewed at ~9 min, ~19 min, ~29 min


def test_relogin_after_401(httpserver):
    app = FakeApp()
    httpserver.expect_request("").respond_with_handler(app)
    mgr, _ = manager(httpserver.port, accounts=ACCOUNTS[:1])
    alice = mgr.login_all()[1]
    app.revoked.add(alice.headers["Authorization"][7:])               # server kills the session
    r = alice.get(httpserver.url_for("/me"))
    assert r.status_code == 200 and alice.logins == 2


def test_api_key_recipe(httpserver):
    httpserver.expect_request("").respond_with_handler(FakeApp())
    scope = lab_scope(in_scope={"domains": [f"localhost:{httpserver.port}"], "ips": [], "paths_excluded": []},
                      accounts=[{"role": "service", "id": "svc"}])
    http = ScopedClient(ScopeGuard(scope))
    c = {"x": {"match": f"localhost:{httpserver.port}", "recipe": {"type": "api_key", "name": "X-API-Key"},
               "accounts": {"svc": {"key": "k-123"}}}}
    svc = SessionManager(scope, http, f"http://localhost:{httpserver.port}", c).login_all()[1]
    assert svc.get(httpserver.url_for("/api/key-only")).status_code == 200


def test_sessions_stay_inside_scope(httpserver):
    httpserver.expect_request("").respond_with_handler(FakeApp())
    mgr, audit = manager(httpserver.port, accounts=ACCOUNTS[:1])
    alice = mgr.login_all()[1]
    from warden.core.http import OutOfScopeError
    with pytest.raises(OutOfScopeError):
        alice.get("http://evil.example/steal")
    assert audit[-1][3] is False


def test_evidence_masks_session_secrets():
    req = httpx.Request("GET", "http://x/me", headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.secret",
                                                        "Cookie": "sid=session-abcdef; theme=dark"})
    resp = httpx.Response(200, headers={"Set-Cookie": "sid=newsecret123; Path=/; HttpOnly"}, request=req)
    ev = evidence(resp)
    blob = ev["request"] + ev["response"]
    assert "secret" not in blob.replace("(masked)", "") and "session-abcdef" not in blob
    assert "Bearer eyJh…(masked)" in blob and "Path=/" in blob


def test_load_credentials_missing_file(tmp_path):
    assert load_credentials(tmp_path / "none.yaml") == {}


def test_role_matrix_plugin(httpserver, monkeypatch):
    app = FakeApp()
    httpserver.expect_request("").respond_with_handler(app)
    ctx, t = make_ctx(httpserver.port)
    ctx.scope = dict(ctx.scope, accounts=ACCOUNTS)
    monkeypatch.setattr("warden.auth.sessions.load_credentials", lambda *a: creds(httpserver.port))
    ctx.assets = [AssetOut(kind="endpoint", value=f"{t.base_url}/admin/stats", data={"in_scope": True}),
                  AssetOut(kind="endpoint", value=f"{t.base_url}/public", data={"in_scope": True}),
                  AssetOut(kind="endpoint", value=f"{t.base_url}/api/logout", data={"in_scope": True}),
                  AssetOut(kind="endpoint", value=f"GET {t.base_url}/users/{{id}}",
                           data={"method": "GET", "url": f"{t.base_url}/users/{{id}}", "params": [], "in_scope": True})]
    res = RoleMatrix().run(t, ctx)
    cells = {(a.data["url"].rsplit("/", 1)[-1], a.data["account"] or "anonymous"): a.data for a in res.assets}
    assert cells[("stats", "anonymous")]["access"] == "denied"
    assert cells[("stats", "alice")]["access"] == "denied" and cells[("stats", "admin1")]["access"] == "allowed"
    assert cells[("stats", "admin1")]["role"] == "admin" and cells[("stats", "admin1")]["auth_required"] is True
    assert cells[("public", "bob")]["auth_required"] is False
    assert not any("logout" in k[0] for k in cells)                    # never ends a session
    assert not any("{id}" in a.data["url"] for a in res.assets)       # templates without example skipped
    assert not any(req.path == "/api/logout" for req, _ in httpserver.log)


def test_token_also_sent_as_cookie(httpserver):
    """Juice Shop: /rest/user/whoami reads the JWT from the token cookie, not the header."""
    def handler(request):
        if request.path == "/api/login":
            return Response(json.dumps({"authentication": {"token": make_jwt("alice@lab", time.time() + 600)}}),
                            content_type="application/json")
        if request.path == "/whoami":
            return Response(json.dumps({"email": "alice@lab"} if request.cookies.get("token") else {}),
                            content_type="application/json")
        return Response("ok")
    httpserver.expect_request("").respond_with_handler(handler)
    scope = lab_scope(in_scope={"domains": [f"localhost:{httpserver.port}"], "ips": [], "paths_excluded": []},
                      accounts=ACCOUNTS[:1])
    c = creds(httpserver.port)
    c["lab"]["recipe"]["cookie"] = "token"
    c["lab"]["check"] = {"url": "/whoami", "expect_contains": "email"}
    mgr = SessionManager(scope, ScopedClient(ScopeGuard(scope)), f"http://localhost:{httpserver.port}", c)
    assert [s.account for s in mgr.login_all()] == [None, "alice"], mgr.errors


def test_token_cookie_only_for_its_host():
    from warden.auth.sessions import cookie_domain
    c = httpx.Cookies()
    c.set("token", "abc", domain=cookie_domain("http://localhost:3000"))
    for host, sent in (("localhost:3000", True), ("127.0.0.1:3000", False), ("evil.example", False)):
        r = httpx.Request("GET", f"http://{host}/x")
        c.set_cookie_header(r)
        assert (r.headers.get("cookie") == "token=abc") is sent, host
    assert cookie_domain("https://api.shopai.lab") == "api.shopai.lab"


def test_login_url_out_of_scope_is_an_error_not_a_crash(httpserver):
    """A recipe pointing outside the scope must not stop the other sessions."""
    httpserver.expect_request("").respond_with_handler(FakeApp())
    mgr, audit = manager(httpserver.port, accounts=ACCOUNTS[:2])
    mgr.sessions[1].recipe = dict(mgr.sessions[1].recipe, url="http://evil.example/login")
    active = mgr.login_all()
    assert [s.account for s in active] == [None, "bob"]
    assert any("alice" in e and "blocked" in e for e in mgr.errors)
    assert any(a[3] is False and "evil.example" in a[2] for a in audit)


def test_target_without_credentials_reports_once(httpserver):
    httpserver.expect_request("").respond_with_handler(FakeApp())
    scope = lab_scope(in_scope={"domains": [f"localhost:{httpserver.port}"], "ips": [], "paths_excluded": []},
                      accounts=ACCOUNTS)
    mgr = SessionManager(scope, ScopedClient(ScopeGuard(scope)), f"http://localhost:{httpserver.port}", creds=
                         {"other": {"match": "elsewhere:1", "recipe": {}, "accounts": {}}})
    assert mgr.errors == [f"no credentials configured for http://localhost:{httpserver.port}: anonymous session only"]
    assert [s.account for s in mgr.login_all()] == [None]

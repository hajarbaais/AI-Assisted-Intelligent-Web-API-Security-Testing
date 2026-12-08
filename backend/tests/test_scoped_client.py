import pytest

from warden.core.http import OutOfScopeError, ScopedClient
from warden.scope.guard import ScopeGuard

from conftest import lab_scope


def _client(port, audit):
    scope = lab_scope(in_scope={"domains": [f"localhost:{port}"], "ips": [], "paths_excluded": ["/private"]})
    return ScopedClient(ScopeGuard(scope), audit=lambda *a: audit.append(a))


def test_redirect_to_out_of_scope_is_blocked(httpserver):
    httpserver.expect_request("/").respond_with_data("", status=302, headers={"Location": "http://evil.example/"})
    audit = []
    c = _client(httpserver.port, audit)
    with pytest.raises(OutOfScopeError):
        c.get(httpserver.url_for("/"))
    assert audit[0][3] is True and audit[1][3] is False   # first hop allowed, redirect blocked
    assert "evil.example" in audit[1][2]


def test_excluded_path_never_sent(httpserver):
    audit = []
    c = _client(httpserver.port, audit)
    with pytest.raises(OutOfScopeError):
        c.get(httpserver.url_for("/private/data"))
    assert len(httpserver.log) == 0                       # nothing reached the server


def test_kill_switch(httpserver):
    httpserver.expect_request("/").respond_with_data("ok")
    c = _client(httpserver.port, [])
    assert c.get(httpserver.url_for("/")).text == "ok"
    c.stopped.set()
    with pytest.raises(OutOfScopeError):
        c.get(httpserver.url_for("/"))


def test_redirect_without_location_is_returned(httpserver):
    # a 3xx with no Location header must not crash the client
    httpserver.expect_request("/").respond_with_data("moved", status=302)
    c = _client(httpserver.port, [])
    r = c.get(httpserver.url_for("/"))
    assert r.status_code == 302

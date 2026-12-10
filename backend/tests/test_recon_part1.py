"""Member A - recon plugins part 1: live hosts, fingerprint, WAF, security headers, TLS."""
import shutil
import socket
import ssl
import subprocess
import threading

import pytest
from werkzeug.wrappers import Response

from warden.core.http import ScopedClient
from warden.core.plugin import Context, Target, all_plugins
from warden.plugins.recon.fingerprint import Fingerprint, detect
from warden.plugins.recon.http_probe import HttpProbe
from warden.plugins.recon.security_headers import FOREIGN_ORIGIN, SecurityHeaders
from warden.plugins.recon.tls import TlsCheck
from warden.plugins.recon.waf import PROBE_PARAM, WafDetect
from warden.plugins.recon._common import mask_url
from warden.scope.guard import ScopeGuard

from conftest import lab_scope


def make_ctx(port, scheme="http", host="127.0.0.1"):
    # Use 127.0.0.1, not "localhost": on Windows, resolving localhost tries IPv6
    # (::1) first and adds ~2s per connection, which stalls the httpserver tests.
    is_ip = all(part.isdigit() for part in host.split("."))
    in_scope = {
        "domains": [] if is_ip else [f"{host}:{port}"],
        "ips": [f"{host}:{port}"] if is_ip else [],
        "paths_excluded": [],
    }
    scope = lab_scope(in_scope=in_scope)
    audit = []
    http = ScopedClient(ScopeGuard(scope), audit=lambda *a: audit.append(a))
    t = Target(f"{scheme}://{host}:{port}")
    ctx = Context(scope=scope, http=http, targets=[t])
    ctx.audit = audit
    return ctx, t


def titles(res):
    return [f.title for f in res.findings]


def test_all_recon_plugins_registered():
    ids = set(all_plugins())
    assert {"recon.http_probe", "recon.fingerprint", "recon.waf", "recon.security_headers", "recon.tls"} <= ids
    for pid, cls in all_plugins().items():
        if pid.startswith("recon."):
            assert cls.meta.category == "recon" and cls.meta.intensity == "safe"
            assert cls.meta.wstg, pid


# ---------------- live hosts + shared home page
def test_http_probe_and_home_page_fetched_once(httpserver):
    httpserver.expect_request("/").respond_with_data("<html><title> OWASP\n Juice Shop </title></html>",
                                                     content_type="text/html", headers={"Server": "lab"})
    ctx, t = make_ctx(httpserver.port)
    res = HttpProbe().run(t, ctx)
    assert res.assets[0].kind == "host" and res.assets[0].data["title"] == "OWASP Juice Shop"
    Fingerprint().run(t, ctx)
    assert len(httpserver.log) == 1                      # second plugin reused the page


def test_dead_host_is_skipped():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]                        # nothing listens there
    ctx, t = make_ctx(port)
    res = HttpProbe().run(t, ctx)
    assert res.errors and not res.assets
    assert not Fingerprint().applies_to(t, ctx)


# ---------------- fingerprint
def test_detect_juice_shop_like_page():
    body = ('<html><head><title>OWASP Juice Shop</title><meta name="generator" content="Hugo 0.92.1">'
            '</head><body><app-root></app-root><script src="runtime.abc.js"></script>'
            '<script src="jquery-3.6.0.min.js"></script></body></html>')
    found = detect({"server": "nginx/1.18.0", "x-powered-by": "Express"}, ["connect.sid"], body)
    assert found["nginx"]["version"] == "1.18.0"
    assert "Express" in found and "Angular" in found
    assert found["jQuery"]["version"] == "3.6.0"
    assert found["Hugo"]["version"] == "0.92.1"


def test_fingerprint_plugin_reports_version_leak(httpserver):
    httpserver.expect_request("/").respond_with_data(
        "<div id=\"root\"></div>", content_type="text/html",
        headers={"Server": "Apache/2.4.49 (Unix)", "X-Powered-By": "PHP/7.4.3", "Set-Cookie": "PHPSESSID=x"})
    ctx, t = make_ctx(httpserver.port)
    res = Fingerprint().run(t, ctx)
    values = {a.value for a in res.assets}
    assert {"Apache httpd 2.4.49", "PHP 7.4.3", "React"} <= values
    f = res.findings[0]
    assert f.title.startswith("Software version disclosed") and f.cwe == [200] and f.evidence


def test_fingerprint_no_version_no_finding():
    import httpx
    ctx, t = make_ctx(1)
    # seed the shared home page (a real test server always adds its own versioned Server header)
    ctx._home_cache = {t.base_url: httpx.Response(200, headers={"server": "nginx"}, text="ok",
                                                  request=httpx.Request("GET", t.base_url + "/"))}
    res = Fingerprint().run(t, ctx)
    assert [a.value for a in res.assets] == ["nginx"] and not res.findings


# ---------------- WAF
def _waf_handler(blocking, extra_headers=None):
    def handler(request):
        if blocking and PROBE_PARAM in request.args:
            return Response("<h1>Request blocked by Web Application Firewall</h1>", status=403)
        return Response("<html>shop</html>", status=200, headers=extra_headers or {}, content_type="text/html")
    return handler


def test_waf_detected_by_block(httpserver):
    httpserver.expect_request("/").respond_with_handler(_waf_handler(True))
    ctx, t = make_ctx(httpserver.port)
    res = WafDetect().run(t, ctx)
    assert [a.value for a in res.assets] == ["Unknown WAF"] and res.assets[0].data["blocks_attacks"]


def test_waf_vendor_from_headers(httpserver):
    httpserver.expect_request("/").respond_with_handler(
        _waf_handler(False, {"Server": "cloudflare", "CF-RAY": "8a1b-CDG", "Set-Cookie": "__cf_bm=1"}))
    ctx, t = make_ctx(httpserver.port)
    res = WafDetect().run(t, ctx)
    assert [a.value for a in res.assets] == ["Cloudflare"]
    assert res.assets[0].data["blocks_attacks"] is False


def test_no_waf(httpserver):
    httpserver.expect_request("/").respond_with_handler(_waf_handler(False))
    ctx, t = make_ctx(httpserver.port)
    assert not WafDetect().run(t, ctx).assets


def test_waf_active_probe_skipped_in_safe_scope(httpserver):
    # In a 'safe' engagement the attack-looking probe must never be sent.
    httpserver.expect_request("/").respond_with_handler(_waf_handler(True))
    ctx, t = make_ctx(httpserver.port)
    ctx.scope["intensity"] = "safe"
    res = WafDetect().run(t, ctx)
    assert not res.assets                                   # block never triggered: probe not sent
    assert not any(PROBE_PARAM in req.args for req, _ in httpserver.log)


def test_mask_url_redacts_secrets():
    assert mask_url("https://api.lab/u?token=abc&q=hi") == "https://api.lab/u?token=***&q=hi"
    assert mask_url("http://user:pw@host:3000/x?session=deadbeef") == "http://***@host:3000/x?session=***"
    assert mask_url("https://host/p?q=safe") == "https://host/p?q=safe"


# ---------------- security headers, cookies, CORS
def test_insecure_site_findings(httpserver):
    def handler(request):
        h = {"Set-Cookie": "session_id=abc; Path=/"}
        if request.headers.get("Origin"):
            h.update({"Access-Control-Allow-Origin": request.headers["Origin"],
                      "Access-Control-Allow-Credentials": "true"})
        return Response("<html></html>", headers=h, content_type="text/html")
    httpserver.expect_request("/").respond_with_handler(handler)
    ctx, t = make_ctx(httpserver.port)
    res = SecurityHeaders().run(t, ctx)
    got = titles(res)
    assert "Missing Content-Security-Policy" in got
    assert "Clickjacking: page can be framed" in got
    assert "Missing X-Content-Type-Options: nosniff" in got
    assert any(x.startswith("Cookie 'session_id' without HttpOnly") for x in got)
    cors = [f for f in res.findings if f.title.startswith("CORS reflects")][0]
    assert cors.severity == "high" and FOREIGN_ORIGIN in cors.description
    assert "Missing HSTS header" not in got               # plain HTTP: HSTS not applicable
    assert all(f.evidence and f.wstg and f.cwe for f in res.findings)


def test_hardened_site_is_clean(httpserver):
    httpserver.expect_request("/").respond_with_data("<html></html>", content_type="text/html", headers={
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Set-Cookie": "session_id=abc; HttpOnly; SameSite=Strict"})
    ctx, t = make_ctx(httpserver.port)
    assert SecurityHeaders().run(t, ctx).findings == []


def test_cors_wildcard_is_info(httpserver):
    httpserver.expect_request("/").respond_with_data("{}", content_type="application/json", headers={
        "Access-Control-Allow-Origin": "*", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})
    ctx, t = make_ctx(httpserver.port)
    res = SecurityHeaders().run(t, ctx)
    assert [(f.title, f.severity) for f in res.findings] == [("CORS allows any origin (*)", "info")]


# ---------------- TLS (local server with a self-signed certificate)
@pytest.fixture
def tls_server(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "10",
                    "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(crt)],
                   check=True, capture_output=True)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(crt, key)
    try:
        with pytest.warns(DeprecationWarning):
            sctx.minimum_version = ssl.TLSVersion.TLSv1
        sctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                with sctx.wrap_socket(conn, server_side=True) as c:
                    c.settimeout(1)
                    try:
                        c.recv(1)
                    except OSError:
                        pass
            except (ssl.SSLError, OSError):
                conn.close()

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    yield srv.getsockname()[1]
    stop.set()
    th.join(2)
    srv.close()


def test_tls_self_signed_and_expiring(tls_server):
    ctx, t = make_ctx(tls_server, scheme="https", host="localhost")  # TLS needs a hostname (SNI + cert CN)
    res = TlsCheck().run(t, ctx)
    assert not res.errors, res.errors
    cert = res.assets[0]
    assert cert.kind == "certificate" and cert.data["subject"]["commonName"] == "localhost"
    assert cert.data["protocol"] in ("TLSv1.2", "TLSv1.3") and cert.data["trusted"] is False
    got = titles(res)
    assert "TLS certificate not trusted" in got
    assert "TLS certificate expires soon" in got          # made with -days 10
    # each deprecated protocol is either accepted (finding) or reported as not testable locally
    for p in ("TLSv1", "TLSv1.1"):
        assert not (p in cert.data["deprecated_protocols"] and p in cert.data["not_tested"]), cert.data
    if cert.data["deprecated_protocols"]:
        assert any(x.startswith("Deprecated TLS protocol accepted") for x in got)
    # every handshake went through the scope guard and the audit log
    assert ctx.audit and all(a[1] == "TLS" and a[3] for a in ctx.audit)


def test_tls_skips_http_targets(httpserver):
    ctx, t = make_ctx(httpserver.port)
    assert not TlsCheck().applies_to(t, ctx)


def test_tls_probe_respects_scope():
    from warden.core.http import OutOfScopeError
    ctx, _ = make_ctx(4443, scheme="https")
    with pytest.raises(OutOfScopeError):
        ctx.http.tls_probe("https://evil.example/", plugin="recon.tls")
    assert ctx.audit[-1][3] is False

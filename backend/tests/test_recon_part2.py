"""Member A - recon plugins part 2: exposed files, JS harvesting, subdomains."""
import pytest
from werkzeug.wrappers import Response

from warden.core.plugin import all_plugins
from warden.plugins.recon import subdomains as sub_mod
from warden.plugins.recon.exposed_files import ExposedFiles, redact
from warden.plugins.recon.js_harvest import JsHarvest, find_endpoints, find_secrets
from warden.plugins.recon.subdomains import Subdomains, base_domains

from conftest import lab_scope
from test_recon_part1 import make_ctx, titles

AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"            # split so secret scanners do not flag this test file
GH_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


# ---------------- exposed files
def _site(files: dict, soft404: bool = False, listing: bool = False):
    def handler(request):
        if request.path in files:
            body, ctype = files[request.path]
            return Response(body, status=200, content_type=ctype)
        if listing and request.path == "/ftp/":
            return Response("<html><title>listing directory /ftp</title><a href=\"acquisitions.md\">a</a>"
                            "<a href=\"package.json.bak\">b</a></html>", content_type="text/html")
        if soft404:   # SPA: every unknown path returns the app shell with 200
            return Response("<html><app-root></app-root>" + "x" * 2000 + "</html>", status=200,
                            content_type="text/html")
        return Response("not found", status=404)
    return handler


def test_real_exposed_files_found(httpserver):
    httpserver.expect_request("").respond_with_handler(_site({
        "/": ("<html>home</html>", "text/html"),
        "/.git/HEAD": ("ref: refs/heads/main\n", "text/plain"),
        "/.env": ("APP_ENV=prod\nDB_PASSWORD=hunter2-very-secret\n", "text/plain"),
        "/backup.zip": (b"PK\x03\x04" + b"\x00" * 100, "application/zip"),
        "/robots.txt": ("User-agent: *\nDisallow: /secret-admin\nDisallow: /\n", "text/plain"),
    }, listing=True))
    ctx, t = make_ctx(httpserver.port)
    res = ExposedFiles().run(t, ctx)
    got = titles(res)
    assert "Git repository exposed (.git)" in got
    assert "Environment file exposed (.env)" in got
    assert "Backup archive exposed" in got
    assert "Directory listing enabled: /ftp/" in got
    env = [f for f in res.findings if ".env" in f.title][0]
    assert "hunter2" not in env.evidence[0]["response"]       # secret redacted
    assert "DB_PASSWORD=hu…(redacted)" in env.evidence[0]["response"]
    paths = {a.value for a in res.assets}
    assert f"{t.base_url}/secret-admin" in paths and f"{t.base_url}/ftp/package.json.bak" in paths


def test_soft_404_gives_no_false_positive(httpserver):
    """Juice-Shop-like SPA: every path answers 200 with the same page -> nothing reported."""
    httpserver.expect_request("").respond_with_handler(_site({}, soft404=True))
    ctx, t = make_ctx(httpserver.port)
    res = ExposedFiles().run(t, ctx)
    assert res.findings == [] and res.assets == []


def test_soft_404_still_finds_real_file(httpserver):
    httpserver.expect_request("").respond_with_handler(_site(
        {"/.git/config": ("[core]\n\trepositoryformatversion = 0\n", "text/plain")}, soft404=True))
    ctx, t = make_ctx(httpserver.port)
    assert titles(ExposedFiles().run(t, ctx)) == ["Git configuration exposed"]


def test_excluded_paths_are_never_requested(httpserver):
    httpserver.expect_request("").respond_with_handler(_site({}))
    ctx, t = make_ctx(httpserver.port)
    ctx.http.guard._excluded.append("/.git")
    ExposedFiles().run(t, ctx)
    assert not any(req.path.startswith("/.git") for req, _ in httpserver.log)
    assert any("/.git" in a[2] and a[3] is False for a in ctx.audit)   # blocked AND audited


def test_redact():
    assert redact("API_KEY=abcdef123\nNAME=shop") == "API_KEY=ab…(redacted)\nNAME=shop"


# ---------------- JS harvesting
JUICE_LIKE_JS = (
    'const a="/rest/user/login",b="/api/Products/"+id,c=`/rest/basket/${bid}`;'
    'this.http.get("/rest/admin/application-version");fetch("https://api.shopai.lab/v1/orders?limit=5");'
    'var cdn="https://fonts.googleapis.com/css";var img="/api/logo.png";'
    f'var k="{AWS_KEY}";var t="{GH_TOKEN}";var apiKey="Zx9#kLm2$Qr7vT1pW8";var password="password123";'
    'var placeholder={apiKey:"YOUR_API_KEY_HERE"};\n//# sourceMappingURL=main.js.map')


def test_find_endpoints():
    e = find_endpoints(JUICE_LIKE_JS)
    assert {"/rest/user/login", "/api/Products/", "/rest/admin/application-version",
            "https://api.shopai.lab/v1/orders?limit=5"} <= e
    assert "/api/logo.png" not in e and "https://fonts.googleapis.com/css" not in e


def test_find_secrets():
    s = {x["type"]: x for x in find_secrets(JUICE_LIKE_JS)}
    assert s["AWS access key"]["value"] == AWS_KEY and s["AWS access key"]["severity"] == "high"
    assert "GitHub token" in s
    assert "Hard-coded apikey" in s                      # high entropy value
    values = [x["value"] for x in s.values()]
    assert "password123" not in values                   # low entropy (3.3 bits): a word, not a key
    assert "YOUR_API_KEY_HERE" not in values             # placeholder ignored


def test_js_plugin_end_to_end(httpserver):
    html = ('<html><script src="/main.js"></script><script src="https://cdn.evil-cdn.com/lib.js"></script>'
            '<script>var cfg={endpoint:"/api/Feedbacks"}</script></html>')
    httpserver.expect_request("/").respond_with_data(html, content_type="text/html")
    httpserver.expect_request("/main.js").respond_with_data(JUICE_LIKE_JS, content_type="application/javascript")
    httpserver.expect_request("/main.js.map").respond_with_data('{"version":3,"sources":["app.ts"]}')
    ctx, t = make_ctx(httpserver.port)
    res = JsHarvest().run(t, ctx)

    js = {a.value: a.data["in_scope"] for a in res.assets if a.kind == "js_file"}
    assert js == {f"{t.base_url}/main.js": True, "https://cdn.evil-cdn.com/lib.js": False}
    eps = {a.value for a in res.assets if a.kind == "endpoint"}
    assert f"{t.base_url}/rest/user/login" in eps and f"{t.base_url}/api/Feedbacks" in eps
    got = titles(res)
    assert "AWS access key exposed in JavaScript" in got
    assert "JavaScript source map exposed" in got
    aws = [f for f in res.findings if f.title.startswith("AWS")][0]
    blob = str(aws.model_dump())
    assert AWS_KEY not in blob and "AKIA…OP" in blob    # never stored in clear
    # the third-party CDN file was never requested, not even as a blocked attempt
    assert not any("evil-cdn" in a[2] for a in ctx.audit)


# ---------------- subdomains
def test_base_domains_only_public_wildcards():
    s = lab_scope(in_scope={"domains": ["*.shopai.lab", "*.example-corp.ma", "app.other.com", "*.co"],
                            "ips": [], "paths_excluded": []})
    assert base_domains(s) == ["example-corp.ma"]


def test_subdomains_adds_only_in_scope_live_targets(monkeypatch):
    ctx, t = make_ctx(1)
    ctx.scope = lab_scope(in_scope={"domains": ["*.example-corp.ma"], "ips": [], "paths_excluded": []},
                          out_of_scope=["mail.example-corp.ma"])
    from warden.scope.guard import ScopeGuard
    ctx.http.guard = ScopeGuard(ctx.scope)
    monkeypatch.setattr(sub_mod, "run_subfinder",
                        lambda d: ["www.example-corp.ma", "mail.example-corp.ma", "dead.example-corp.ma"])
    monkeypatch.setattr(sub_mod, "resolves", lambda h: not h.startswith("dead"))
    p = Subdomains()
    assert p.applies_to(t, ctx)
    res = p.run(t, ctx)
    data = {a.value: a.data for a in res.assets}
    assert data["mail.example-corp.ma"]["in_scope"] is False
    assert data["dead.example-corp.ma"]["resolves"] is False
    bases = [x.base_url for x in ctx.targets]
    assert "https://www.example-corp.ma" in bases and "http://www.example-corp.ma" in bases
    assert not any("mail." in b or "dead." in b for b in bases)
    assert not p.applies_to(t, ctx)                       # runs once per scan


def test_subfinder_missing_is_reported_not_crashing(monkeypatch):
    ctx, t = make_ctx(1)
    ctx.scope = lab_scope(in_scope={"domains": ["*.example-corp.ma"], "ips": [], "paths_excluded": []})
    monkeypatch.setattr(sub_mod.shutil, "which", lambda name: None)
    res = Subdomains().run(t, ctx)
    assert res.errors and "not installed" in res.errors[0]


def test_plugin_order_subdomains_first():
    recon = [p for p in all_plugins() if p.startswith("recon.")]
    assert recon[0] == "recon.subdomains" and recon[1] == "recon.http_probe"


def test_metrics_and_redirected_api_docs(httpserver):
    httpserver.expect_request("/api-docs").respond_with_data("", status=301, headers={"Location": "/api-docs/"})
    httpserver.expect_request("").respond_with_handler(_site({
        "/metrics": ("# HELP http_requests_total Total\n# TYPE http_requests_total counter\n", "text/plain"),
        "/api-docs/": ("<html><link href=\"swagger-ui.css\"></html>", "text/html"),
    }))
    ctx, t = make_ctx(httpserver.port)
    res = ExposedFiles().run(t, ctx)
    assert "Prometheus metrics exposed" in titles(res)
    assert any(a.kind == "endpoint" and a.value.endswith("/api-docs") for a in res.assets)

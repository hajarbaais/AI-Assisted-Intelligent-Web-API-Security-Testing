"""Technology fingerprinting (Member A) - WSTG-INFO-02, INFO-08, INFO-09.

Passive: only reads the home page already fetched (headers, cookies, HTML).
Each rule = (technology, category, where, regex). A version captured in a
response header is also reported as an information-disclosure finding.
"""
from __future__ import annotations

import re

from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import evidence, finding, home, is_live

# where: "header:<name>", "cookie" (cookie names), "body"
RULES: list[tuple[str, str, str, str]] = [
    # web servers / proxies
    ("nginx", "web_server", "header:server", r"nginx(?:/([\d.]+))?"),
    ("Apache httpd", "web_server", "header:server", r"apache(?:/([\d.]+))?"),
    ("Microsoft IIS", "web_server", "header:server", r"microsoft-iis(?:/([\d.]+))?"),
    ("LiteSpeed", "web_server", "header:server", r"litespeed"),
    ("Caddy", "web_server", "header:server", r"caddy"),
    ("Envoy", "proxy", "header:server", r"envoy"),
    ("Gunicorn", "app_server", "header:server", r"gunicorn(?:/([\d.]+))?"),
    ("Uvicorn", "app_server", "header:server", r"uvicorn"),
    ("Werkzeug", "app_server", "header:server", r"werkzeug(?:/([\d.]+))?"),
    ("Kestrel", "app_server", "header:server", r"kestrel"),
    ("Jetty", "app_server", "header:server", r"jetty(?:\(([\d.]+))?"),
    ("Apache Tomcat", "app_server", "header:server", r"tomcat|apache-coyote"),
    # languages / frameworks
    ("Express", "framework", "header:x-powered-by", r"express"),
    ("PHP", "language", "header:x-powered-by", r"php(?:/([\d.]+))?"),
    ("ASP.NET", "framework", "header:x-powered-by", r"asp\.net"),
    ("ASP.NET", "framework", "header:x-aspnet-version", r"([\d.]+)"),
    ("Next.js", "framework", "header:x-powered-by", r"next\.js(?:\s*([\d.]+))?"),
    ("Servlet", "language", "header:x-powered-by", r"servlet(?:/([\d.]+))?"),
    ("Django", "framework", "cookie", r"^csrftoken$|^django_language$"),
    ("Laravel", "framework", "cookie", r"^laravel_session$|^XSRF-TOKEN$"),
    ("PHP", "language", "cookie", r"^PHPSESSID$"),
    ("Java", "language", "cookie", r"^JSESSIONID$"),
    ("ASP.NET", "framework", "cookie", r"^ASP\.NET_SessionId$|^\.AspNetCore\."),
    ("Express", "framework", "cookie", r"^connect\.sid$"),
    ("Flask", "framework", "cookie", r"^session$"),
    # front-end
    ("Angular", "frontend", "body", r"\bng-version=\"([\d.]+)\"|<app-root\b|src=\"(?:runtime|polyfills)[.\w-]*\.js\""),
    ("React", "frontend", "body", r"data-reactroot|__REACT_DEVTOOLS|react(?:\.production)?\.min\.js|id=\"root\"></div>"),
    ("Next.js", "framework", "body", r"__NEXT_DATA__|/_next/static/"),
    ("Vue.js", "frontend", "body", r"\bdata-v-[0-9a-f]{6,}|vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js|id=\"app\"></div>"),
    ("Nuxt", "framework", "body", r"__NUXT__|/_nuxt/"),
    ("jQuery", "library", "body", r"jquery[.-]?([\d.]+)?(?:\.min)?\.js"),
    ("Bootstrap", "library", "body", r"bootstrap(?:\.min)?\.(?:css|js)"),
    ("WordPress", "cms", "body", r"/wp-content/|/wp-includes/"),
    ("Drupal", "cms", "body", r"drupal-settings-json|/sites/default/files/"),
    ("Joomla", "cms", "body", r"/media/jui/|joomla!"),
    ("Swagger UI", "api_doc", "body", r"swagger-ui(?:-bundle)?\.js|swagger-ui\.css"),
    ("GraphQL", "api", "body", r"graphiql|graphql-playground"),
]
GENERATOR_RE = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I)
VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
_COMPILED = [(t, c, w, re.compile(rx, re.I)) for t, c, w, rx in RULES]


def detect(headers, cookie_names: list[str], body: str) -> dict[str, dict]:
    """Pure function (easy to unit test): returns {technology: {category, version, evidence}}."""
    found: dict[str, dict] = {}

    def add(tech, cat, version, ev):
        cur = found.setdefault(tech, {"category": cat, "version": None, "evidence": []})
        if version and not cur["version"]:
            cur["version"] = version
        if ev not in cur["evidence"]:
            cur["evidence"].append(ev)

    for tech, cat, where, rx in _COMPILED:
        if where.startswith("header:"):
            name = where.split(":", 1)[1]
            val = headers.get(name)
            if val and (m := rx.search(val)):
                add(tech, cat, next((g for g in m.groups() if g), None), f"header {name}: {val}")
        elif where == "cookie":
            for c in cookie_names:
                if rx.search(c):
                    add(tech, cat, None, f"cookie {c}")
        elif (m := rx.search(body)):
            add(tech, cat, next((g for g in m.groups() if g), None), f"html: {m.group(0)[:80]}")
    if (m := GENERATOR_RE.search(body)):
        gen = m.group(1).strip()
        vm = re.search(r"([\d]+(?:\.[\d]+)+)", gen)
        add(gen.split(" ")[0], "generator", vm.group(1) if vm else None, f"meta generator: {gen}")
    return found


@register
class Fingerprint(Plugin):
    meta = PluginMeta(id="recon.fingerprint", name="Technology fingerprint", category="recon",
                      wstg=("WSTG-INFO-02", "WSTG-INFO-08", "WSTG-INFO-09"),
                      description="Identifies web server, frameworks and front-end libraries (passive).")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return is_live(target, ctx)

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        r = home(target, ctx, self.meta.id)
        if r is None:
            return res
        found = detect(r.headers, list(r.cookies.keys()), r.text[:200_000])
        for tech, info in sorted(found.items()):
            value = f"{tech} {info['version']}" if info["version"] else tech
            res.assets.append(AssetOut(kind="technology", value=value,
                                       data={**info, "name": tech, "host": target.base_url}))
        leaks = [f"{h}: {r.headers[h]}" for h in VERSION_HEADERS
                 if h in r.headers and re.search(r"\d+\.\d+", r.headers[h])]
        if leaks:
            res.findings.append(finding(
                "Software version disclosed in HTTP headers", "low", str(r.url),
                "The server reveals exact software versions: " + "; ".join(leaks) +
                ". Attackers use them to look up known vulnerabilities (CVE) for that version.",
                wstg=["WSTG-INFO-02"], cwe=[200], owasp=["A05:2021"],
                remediation="Remove or genericise version banners (e.g. nginx 'server_tokens off;', "
                            "Express 'app.disable(\"x-powered-by\")', PHP 'expose_php = Off').",
                evidence_=[evidence(r, "version banners")], data={"headers": leaks}))
        return res

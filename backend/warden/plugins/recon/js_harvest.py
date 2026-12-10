"""JavaScript harvesting (Member A) - WSTG-INFO-05 (content leaks), WSTG-INFO-06 (entry points).

Modern SPAs (Juice Shop: Angular) put the whole API map inside their JS
bundles. This plugin:
1. collects <script src> files of the home page (in scope only: a CDN file
   is listed but never downloaded) and the inline scripts;
2. extracts API endpoints ("/rest/...", "/api/...", full URLs);
3. looks for secrets (cloud keys, tokens, private keys) - redacted in reports;
4. checks for public source maps (.map = original source code).
"""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urljoin, urlsplit

import httpx

from warden.core.http import OutOfScopeError
from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import evidence, finding, home, is_live

MAX_JS_FILES = 30
MAX_JS_BYTES = 4_000_000
MAX_ENDPOINTS = 500

SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.I | re.S)
SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")
# quoted relative paths that look like API routes
ENDPOINT_REL = re.compile(
    r"[\"'`](/(?:api|rest|graphql|gql|v[0-9]+|admin|auth|oauth|user|users|account|accounts|internal|private|"
    r"b2b|socket\.io|metrics|actuator|ws)(?:/[\w\-.~%{}:$]*)*/?(?:\?[\w\-=&.%]*)?)[\"'`]", re.I)
ENDPOINT_ABS = re.compile(r"[\"'`](https?://[\w\-.]+(?::\d+)?(?:/[\w\-./~%{}:$]*)?(?:\?[\w\-=&.%]*)?)[\"'`]")
NOISE = re.compile(r"\.(png|jpe?g|gif|svg|ico|woff2?|ttf|eot|css)(\?|$)|w3\.org|schema\.org|"
                   r"(angular|reactjs|vuejs|github|mozilla|google)\.(io|org|com)/|"
                   r"fonts\.(googleapis|gstatic)\.com|cdnjs\.cloudflare\.com|unpkg\.com|cdn\.jsdelivr\.net", re.I)

# (name, regex, severity) - specific patterns first
SECRETS: list[tuple[str, str, str]] = [
    ("Private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "critical"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "high"),
    ("Google API key", r"\bAIza[0-9A-Za-z\-_]{35}\b", "medium"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b", "high"),
    ("Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b", "high"),
    ("Stripe live secret key", r"\bsk_live_[0-9A-Za-z]{24,}\b", "critical"),
    ("SendGrid API key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b", "high"),
    ("JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "medium"),
]
GENERIC_SECRET = re.compile(
    r"(?i)[\"']?\b(api[_-]?key|apikey|secret|client[_-]?secret|password|passwd|auth[_-]?token|access[_-]?token)"
    r"\b[\"']?\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']")
_SECRETS = [(n, re.compile(rx), sev) for n, rx, sev in SECRETS]


def entropy(s: str) -> float:
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values()) if s else 0.0


def redact(secret: str) -> str:
    return secret[:4] + "…" + secret[-2:] if len(secret) > 10 else "…"


# config objects: {url: hostServer + '/file-upload'} (uploaders, $.ajax, axios.create...)
URL_PROP = re.compile(r"\burl\s*:\s*(?:[\w$.]+\s*\+\s*)?[`\"'](/[\w\-/.]+)[`\"']")


def find_endpoints(js: str) -> set[str]:
    out = {m.group(1) for m in ENDPOINT_REL.finditer(js)}
    out |= {m.group(1) for m in URL_PROP.finditer(js)}
    out |= {m.group(1) for m in ENDPOINT_ABS.finditer(js)}
    return {e for e in out if not NOISE.search(e) and len(e) < 300}


# Angular/TS services: `host = this.hostServer + '/rest/products'` then `this.http.patch(this.host + '/reviews')`
SERVICE_BASE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:this\.)?[\w$]+(?:\.[\w$]+)?\s*\+\s*"
                          r"[`\"'](/[\w\-/.]*)[`\"']")
SERVICE_CALL = re.compile(r"\.http\.(get|post|put|patch|delete)\s*(?:<[^>()]*>)?\(\s*(?:"
                          r"this\.([\w$]+)\s*(?:\+\s*[`\"']([^`\"']*)[`\"'])?"
                          r"|`\$\{this\.([\w$]+)\}([^`]*)`)")
# SPA routers: {path:'administration', component: X} (Angular), {path: '/users/:id', element: ...} (React Router)
SPA_ROUTE = re.compile(r"\{\s*path\s*:\s*[`\"']([\w\-/:]*[\w\-:])[`\"']\s*,\s*(?:component|loadComponent|"
                       r"loadChildren|canActivate|children|redirectTo|element|name)\b")
HASH_ROUTING = re.compile(r"useHash\s*:\s*(?:!0|true)|HashLocationStrategy|createWebHashHistory|HashRouter|"
                          r"href=[\"']#/")


def _template(path: str) -> str:
    """'/${t}/reviews' -> '/{id}/reviews'; ':addressId' -> '{addressId}'; query string dropped."""
    n = [0]

    def ph(_m):
        n[0] += 1
        return "{id}" if n[0] == 1 else "{id%d}" % n[0]
    path = re.sub(r"\$\{[^}]*\}", ph, path.split("?")[0])
    return re.sub(r":(\w+)", r"{\1}", path)


def find_service_calls(js: str) -> set[tuple[str, str]]:
    """{(METHOD, '/rest/products/{id}/reviews')} from service classes that join a base path and a suffix."""
    out = set()
    bases = list(SERVICE_BASE.finditer(js))
    for i, b in enumerate(bases):
        end = bases[i + 1].start() if i + 1 < len(bases) else min(len(js), b.end() + 20000)
        var, base = b.group(1), b.group(2).rstrip("/")
        for c in SERVICE_CALL.finditer(js, b.end(), end):
            if (c.group(2) or c.group(4)) != var:
                continue
            suffix = c.group(3) if c.group(2) else c.group(5)
            path = _template(base + (suffix or ""))
            if path.startswith("/") and len(path) > 1:
                out.add((c.group(1).upper(), path))
    return out


def find_spa_routes(js: str) -> set[str]:
    """Client-side routes ('administration', 'address/edit/{addressId}'), without the leading slash."""
    return {_template(m.group(1).strip("/")) for m in SPA_ROUTE.finditer(js)
            if m.group(1).strip("/") not in ("", "**")}


def find_secrets(js: str) -> list[dict]:
    """Returns [{type, value, severity, context}] - value is the raw secret (redact before storing)."""
    found, seen = [], set()
    for name, rx, sev in _SECRETS:
        for m in rx.finditer(js):
            v = m.group(0)
            if v not in seen:
                seen.add(v)
                found.append({"type": name, "value": v, "severity": sev,
                              "context": js[max(0, m.start() - 40):m.start()].strip()[-40:]})
    for m in GENERIC_SECRET.finditer(js):
        v = m.group(2)
        if v in seen or entropy(v) < 3.5 or re.fullmatch(r"[a-z]+|\$\{.*\}|<.*>|x+|\*+", v, re.I):
            continue                      # placeholders and plain words are not secrets
        seen.add(v)
        found.append({"type": f"Hard-coded {m.group(1).lower()}", "value": v, "severity": "medium",
                      "context": m.group(1)})
    return found


@register
class JsHarvest(Plugin):
    meta = PluginMeta(id="recon.js_harvest", name="JavaScript harvesting (endpoints, secrets)", category="recon",
                      wstg=("WSTG-INFO-05", "WSTG-INFO-06"),
                      description="Extracts API endpoints and secrets from JS files; checks public source maps.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return is_live(target, ctx)

    def _get(self, ctx, url, max_bytes=MAX_JS_BYTES):
        if not ctx.http.guard.check(url).allowed:
            return None                   # third-party file: listed, never downloaded
        try:
            r = ctx.http.get(url, plugin=self.meta.id, max_bytes=max_bytes)
        except (OutOfScopeError, httpx.HTTPError):
            return None
        return r if r.status_code == 200 else None

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        page = home(target, ctx, self.meta.id)
        if page is None:
            return res
        page_url = str(page.url)
        html = page.text[:2_000_000]

        sources: list[tuple[str, str, httpx.Response]] = []       # (label, code, response)
        inline = "\n".join(INLINE_SCRIPT.findall(html))
        if inline.strip():
            sources.append((page_url + " (inline)", inline, page))
        js_urls = []
        for src in SCRIPT_SRC.findall(html):
            u = urljoin(page_url, src)
            if u not in js_urls:
                js_urls.append(u)
        for u in js_urls:
            in_scope = ctx.http.guard.check(u).allowed
            res.assets.append(AssetOut(kind="js_file", value=u, data={"in_scope": in_scope, "page": page_url}))
        for u in [u for u in js_urls if ctx.http.guard.check(u).allowed][:MAX_JS_FILES]:
            r = self._get(ctx, u)
            if r is not None:
                sources.append((u, r.text, r))

        endpoints: dict[str, str] = {}
        calls: dict[tuple[str, str], str] = {}
        routes: dict[str, str] = {}
        hash_routing = bool(HASH_ROUTING.search(html))
        for label, code, resp in sources:
            hash_routing = hash_routing or bool(HASH_ROUTING.search(code))
            for c in find_service_calls(code):
                calls.setdefault(c, label)
            for r in find_spa_routes(code):
                routes.setdefault(r, label)
            for e in find_endpoints(code):
                full = urljoin(target.base_url + "/", e) if e.startswith("/") else e
                endpoints.setdefault(full, label)
            for s in find_secrets(code):
                shown = redact(s["value"])
                ev = evidence(resp, f"{s['type']} in {label}")
                ev["response"] += f"\n\n... {s['context']} {shown} ..."
                res.findings.append(finding(
                    f"{s['type']} exposed in JavaScript", s["severity"], label.replace(" (inline)", ""),
                    f"A {s['type'].lower()} ({shown}) is readable by anyone in {label}. Client-side code "
                    "is public: every secret in it must be considered leaked.",
                    wstg=["WSTG-INFO-05"], cwe=[798], owasp=["A07:2021"],
                    remediation="Remove the secret from front-end code, revoke/rotate it, and call the "
                                "third-party service from the backend instead.",
                    evidence_=[ev], data={"type": s["type"], "redacted": shown, "file": label}))
            if resp is not page and (m := SOURCE_MAP.search(code[-2000:])):
                map_url = urljoin(label, m.group(1))
                mr = self._get(ctx, map_url, max_bytes=200_000)
                if mr is not None and "\"sources\"" in mr.text[:200_000]:
                    res.findings.append(finding(
                        "JavaScript source map exposed", "low", map_url,
                        f"{map_url} is public: it rebuilds the original, un-minified source code "
                        "(comments, file names, internal logic).",
                        wstg=["WSTG-INFO-05"], cwe=[540], owasp=["A05:2021"],
                        remediation="Do not deploy .map files to production (or restrict them).",
                        evidence_=[evidence(mr, "source map")]))

        for full, label in list(endpoints.items())[:MAX_ENDPOINTS]:
            host_ok = ctx.http.guard.check(full).allowed
            res.assets.append(AssetOut(kind="endpoint", value=full, data={
                "source": label, "in_scope": host_ok, "from": "js", "host": urlsplit(full).netloc}))
        for (method, path), label in sorted(calls.items())[:MAX_ENDPOINTS]:
            url = target.base_url + path
            res.assets.append(AssetOut(kind="endpoint", value=f"{method} {url}", data={
                "method": method, "url": url, "path_template": path, "api_type": "rest", "source": "js",
                "params": [{"name": p, "location": "path", "type": "string", "required": True, "example": None}
                           for p in re.findall(r"\{(\w+)\}", path)],
                "status": None, "content_type": None, "role": None, "account": None, "auth_required": None,
                "in_scope": ctx.http.guard.check(url, method).allowed, "from": "js-service", "file": label}))
        prefix = "/#/" if hash_routing else "/"
        for route, label in sorted(routes.items())[:MAX_ENDPOINTS]:
            url = target.base_url + prefix + route
            res.assets.append(AssetOut(kind="endpoint", value=f"GET {url}", data={
                "method": "GET", "url": url, "path_template": prefix + route, "api_type": "page", "source": "js",
                "params": [{"name": p, "location": "path", "type": "string", "required": True, "example": None}
                           for p in re.findall(r"\{(\w+)\}", route)],
                "status": None, "content_type": None, "role": None, "account": None, "auth_required": None,
                "in_scope": True, "from": "js-route", "file": label}))
        if ctx.log:
            ctx.log(f"{target.base_url}: {len(calls)} service calls, {len(routes)} SPA routes, "
                    f"{'hash' if hash_routing else 'path'} routing")
            ctx.log(f"{target.base_url}: {len(sources)} scripts read, {len(endpoints)} endpoints, "
                    f"{len(res.findings)} JS findings")
        return res

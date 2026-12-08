"""OpenAPI / Swagger import (Member A, Sprint 2) - WSTG-INFO-06 (entry points), API9:2023 (inventory).

Finds the API specification of the target and turns every documented operation
into an endpoint, in the ADR-004 `EndpointOut` shape (method, url, path_template,
api_type, source, params[...], auth_required).

Where the spec is looked for (all requests go through the scoped client):
- well-known paths (/openapi.json, /swagger.json, /v3/api-docs, ...);
- endpoint assets found earlier by other plugins (exposed_files, js_harvest);
- Swagger UI pages: the spec URL in the page, or the spec EMBEDDED in
  swagger-ui-init.js (swagger-ui-express, e.g. Juice Shop /api-docs).

Supports OpenAPI 3.x and Swagger 2.0, JSON and YAML, local $ref.
No operation is ever called: this plugin only reads the documentation.

Until the contract v2 classes exist in core/plugin.py (ADR-004, Member B), each
endpoint is returned as AssetOut(kind="endpoint", data=<EndpointOut dict>).
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

import httpx
import yaml

from warden.core.http import OutOfScopeError
from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import evidence, finding, home, is_live

SPEC_PATHS = [
    "/openapi.json", "/openapi.yaml", "/openapi.yml", "/swagger.json", "/swagger.yaml",
    "/v3/api-docs", "/v2/api-docs", "/api-docs", "/api-docs/swagger.json", "/api/openapi.json",
    "/api/swagger.json", "/swagger/v1/swagger.json", "/api/v1/openapi.json", "/docs/openapi.json",
]
UI_PATHS = ["/api-docs/", "/swagger-ui/", "/swagger-ui.html", "/docs", "/swagger/", "/ui/"]
UI_SCRIPTS = re.compile(r"src=[\"']([^\"']*(?:swagger-ui-init|swagger-initializer)\.js)[\"']", re.I)
UI_SPEC_URL = re.compile(r"""\burl\s*:\s*["']([^"']+\.(?:json|ya?ml)|[^"']*api-docs[^"']*)["']""", re.I)
METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")
SENSITIVE = re.compile(r"pass|secret|token|key|auth|session|cookie|otp|pin", re.I)
MAX_SPEC_BYTES = 5_000_000
TYPES = {"string", "integer", "number", "boolean", "object", "array"}


# ------------------------------------------------------------------ parsing (pure)

def load_spec(text: str) -> dict | None:
    """JSON or YAML text -> dict, only if it really is an OpenAPI/Swagger document."""
    text = text.strip()
    try:
        doc = json.loads(text) if text[:1] in "{[" else yaml.safe_load(text)
    except (ValueError, yaml.YAMLError):
        return None
    if isinstance(doc, dict) and ("openapi" in doc or "swagger" in doc) and isinstance(doc.get("paths"), dict):
        return doc
    return None


def embedded_spec(js: str) -> dict | None:
    """swagger-ui-express puts the whole spec in the init script: '"swaggerDoc": { ... }'."""
    m = re.search(r"[\"']?swaggerDoc[\"']?\s*:\s*\{", js)
    if not m:
        return None
    try:
        doc, _ = json.JSONDecoder().raw_decode(js[m.end() - 1:])
    except ValueError:
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get("paths"), dict) else None


def _resolve(doc: dict, node, depth: int = 0):
    """Follow local '$ref' (#/components/..., #/definitions/...). Remote refs are not fetched."""
    while isinstance(node, dict) and "$ref" in node and depth < 10:
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return {}
        cur = doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            cur = cur.get(part, {}) if isinstance(cur, dict) else {}
        node, depth = cur, depth + 1
    return node if isinstance(node, dict) else {}


def _type(schema: dict) -> str:
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), None)
    if schema.get("format") == "binary" or t == "file":
        return "file"
    return t if t in TYPES else "unknown"


def _example(name: str, p: dict, schema: dict) -> str | None:
    if SENSITIVE.search(name):
        return None                      # never keep example passwords / tokens
    for v in (p.get("example"), schema.get("example"), (schema.get("enum") or [None])[0], schema.get("default")):
        if v is not None and not isinstance(v, (dict, list)):
            return str(v)[:100]
    return None


def _body_params(doc: dict, schema: dict, location: str, required: list | None = None) -> list[dict]:
    schema = _resolve(doc, schema)
    for key in ("allOf",):                # merge simple compositions
        if key in schema:
            merged = {"properties": {}, "required": []}
            for part in schema[key]:
                part = _resolve(doc, part)
                merged["properties"].update(part.get("properties") or {})
                merged["required"] += part.get("required") or []
            schema = merged
    if schema.get("type") == "array" and "items" in schema:
        schema = _resolve(doc, schema["items"])
    req = set(required if required is not None else schema.get("required") or [])
    out = []
    for name, prop in (schema.get("properties") or {}).items():
        prop = _resolve(doc, prop)
        out.append({"name": name, "location": location, "type": _type(prop),
                    "required": name in req, "example": _example(name, prop, prop)})
    return out


def base_urls(doc: dict, spec_url: str) -> list[str]:
    """Where the operations live. OAS3: servers[].url (relative to the spec URL). Swagger 2: host + basePath."""
    if "openapi" in doc:
        servers = [s.get("url", "") for s in doc.get("servers") or [] if isinstance(s, dict)] or [""]
        out = []
        for s in servers:
            s = re.sub(r"\{[^}]+\}", "", s)               # server variables: keep the static part
            if s in ("", "/"):
                out.append(f"{urlsplit(spec_url).scheme}://{urlsplit(spec_url).netloc}")
            else:
                out.append(urljoin(spec_url, s).rstrip("/"))
        return list(dict.fromkeys(out))
    parts = urlsplit(spec_url)
    host = doc.get("host") or parts.netloc
    scheme = (doc.get("schemes") or [parts.scheme])[0]
    return [f"{scheme}://{host}{(doc.get('basePath') or '').rstrip('/')}"]


def parse_operations(doc: dict, spec_url: str) -> list[dict]:
    """Every operation as an ADR-004 EndpointOut dict."""
    global_sec = doc.get("security")
    swagger2 = "swagger" in doc
    endpoints = []
    for base in base_urls(doc, spec_url):
        prefix = urlsplit(base).path.rstrip("/")
        for path, item in doc["paths"].items():
            item = _resolve(doc, item)
            shared = item.get("parameters") or []
            for method, op in item.items():
                if method not in METHODS or not isinstance(op, dict):
                    continue
                params, seen = [], set()
                for p in list(op.get("parameters") or []) + list(shared):
                    p = _resolve(doc, p)
                    name, loc = p.get("name"), p.get("in")
                    if not name or (name, loc) in seen:
                        continue
                    seen.add((name, loc))
                    schema = _resolve(doc, p.get("schema") or p)   # Swagger 2 puts type on the param
                    if loc == "body":                               # Swagger 2 body parameter
                        params += _body_params(doc, p.get("schema") or {}, "body")
                    elif loc in ("path", "query", "header", "cookie", "formData"):
                        params.append({"name": name, "location": "body" if loc == "formData" else loc,
                                       "type": _type(schema), "required": bool(p.get("required")) or loc == "path",
                                       "example": _example(name, p, schema)})
                content_types = []
                body = _resolve(doc, op.get("requestBody") or {})
                for ctype, media in (body.get("content") or {}).items():
                    content_types.append(ctype)
                    if not any(x["location"] == "body" for x in params):
                        params += _body_params(doc, (media or {}).get("schema") or {}, "body")
                if swagger2:
                    content_types = op.get("consumes") or doc.get("consumes") or content_types
                sec = op.get("security", global_sec)
                endpoints.append({
                    "method": method.upper(),
                    "url": base + path,
                    "path_template": prefix + path,
                    "api_type": "rest",
                    "source": "openapi",
                    "params": params,
                    "status": None,
                    "content_type": content_types[0] if content_types else None,
                    "role": None,
                    "account": None,
                    "auth_required": None if sec is None else bool(sec),
                    # extra fields, kept in data for the planner and the UI
                    "operation_id": op.get("operationId"),
                    "summary": (op.get("summary") or op.get("description") or "")[:200] or None,
                    "tags": op.get("tags") or [],
                    "deprecated": bool(op.get("deprecated")),
                    "spec_url": spec_url,
                })
    return endpoints


# ------------------------------------------------------------------ plugin

@register
class OpenApiImport(Plugin):
    meta = PluginMeta(id="recon.openapi", name="OpenAPI / Swagger import", category="recon",
                      wstg=("WSTG-INFO-06", "WSTG-INFO-03"),
                      description="Finds the API specification (also embedded in Swagger UI) and imports "
                                  "every documented operation with its parameters.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return is_live(target, ctx)

    def _get(self, ctx: Context, url: str) -> httpx.Response | None:
        if not ctx.http.guard.check(url).allowed:
            return None
        try:
            r = ctx.http.get(url, plugin=self.meta.id, max_bytes=MAX_SPEC_BYTES)
        except (OutOfScopeError, httpx.HTTPError):
            return None
        return r if r.status_code == 200 else None

    def _candidates(self, target: Target, ctx: Context) -> list[str]:
        base = target.base_url
        urls = [base + p for p in SPEC_PATHS]
        for a in ctx.assets:                      # found by exposed_files / js_harvest
            v = a.value.split(" ", 1)[-1]
            if a.kind in ("endpoint", "path") and v.startswith(base) and \
                    re.search(r"openapi|swagger|api-docs", v, re.I):
                urls.append(v)
        return list(dict.fromkeys(urls))

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        if home(target, ctx, self.meta.id) is None:
            return res
        specs: list[tuple[str, dict, httpx.Response]] = []
        seen_docs: set[str] = set()

        def add(url, doc, resp):
            key = json.dumps(doc.get("paths"), sort_keys=True)[:5000]
            if key not in seen_docs:
                seen_docs.add(key)
                specs.append((url, doc, resp))

        for url in self._candidates(target, ctx):
            r = self._get(ctx, url)
            if r is not None and (doc := load_spec(r.text)):
                add(str(r.url), doc, r)
        if not specs:                             # Swagger UI pages: linked or embedded spec
            for ui in UI_PATHS:
                page = self._get(ctx, target.base_url + ui)
                if page is None or "swagger" not in page.text[:20000].lower():
                    continue
                for src in UI_SCRIPTS.findall(page.text):
                    js = self._get(ctx, urljoin(str(page.url), src))
                    if js is not None and (doc := embedded_spec(js.text)):
                        add(str(js.url), doc, js)
                    elif js is not None:
                        for u in UI_SPEC_URL.findall(js.text):
                            sr = self._get(ctx, urljoin(str(page.url), u))
                            if sr is not None and (doc := load_spec(sr.text)):
                                add(str(sr.url), doc, sr)
                for u in UI_SPEC_URL.findall(page.text):
                    sr = self._get(ctx, urljoin(str(page.url), u))
                    if sr is not None and (doc := load_spec(sr.text)):
                        add(str(sr.url), doc, sr)
                if specs:
                    break

        for spec_url, doc, resp in specs:
            eps = parse_operations(doc, spec_url)
            info = doc.get("info") or {}
            title = info.get("title") or "API"
            for e in eps:
                e["in_scope"] = ctx.http.guard.check(e["url"].replace("{", "").replace("}", "")).allowed
                res.assets.append(AssetOut(kind="endpoint", value=f"{e['method']} {e['url']}", data=e))
            deprecated = [f"{e['method']} {e['path_template']}" for e in eps if e["deprecated"]]
            res.findings.append(finding(
                f"API specification publicly accessible: {title}", "info", spec_url,
                f"The {('OpenAPI ' + str(doc.get('openapi'))) if 'openapi' in doc else 'Swagger 2.0'} document "
                f"'{title}' (version {info.get('version', '?')}) is readable without authentication and "
                f"describes {len(eps)} operations. It gives an attacker the full map of the API."
                + (f" Deprecated operations still documented: {', '.join(deprecated[:10])}." if deprecated else ""),
                wstg=["WSTG-INFO-03"], cwe=[200], owasp=["API9:2023"],
                remediation="Publish API documentation only to authenticated developers, and remove "
                            "deprecated operations from production.",
                evidence_=[evidence(resp, "API specification")],
                data={"operations": len(eps), "spec_url": spec_url, "deprecated": deprecated}))
            if ctx.log:
                ctx.log(f"{target.base_url}: imported {len(eps)} operations from {spec_url}")
        return res

"""Attack base (Member A, Sprint 3, epic E6).

Turns the application model (endpoints + parameters, discovered in Sprint 2) into
injectable points, and sends one payload at a time while keeping every other
parameter at a benign baseline value. Every request still goes through the
ScopedClient (scope guard, audit, rate limit, kill switch).

An AttackPlugin subclass only writes `attack(point, ctx)` returning findings; the
base gives it:
- iter_points(ctx): the injectable (endpoint, parameter) pairs, in scope, deduped;
- send(point, value, ctx): a request with `value` injected at this parameter;
- baseline(point, ctx): the same request with a harmless value (cached).

Findings are candidates until a verifier (verify.py / oast.py) proves them.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator
from urllib.parse import urlsplit, urlunsplit

import httpx

from warden.core.http import OutOfScopeError
from warden.core.plugin import Context, FindingOut, Plugin, Target

BASELINE = {"integer": "1", "number": "1", "boolean": "true", "file": "warden.txt"}
BASELINE_DEFAULT = "warden"
INJECTABLE_LOCATIONS = ("query", "body", "path", "header", "cookie", "graphql_var")
SKIP_PARAM = {"_", "__", "callback"}          # cache-busters etc.


@dataclass(frozen=True)
class Point:
    """One injectable parameter of one endpoint."""
    method: str
    url: str                      # concrete URL, path placeholders already filled with baseline
    path_template: str
    api_type: str
    operation: str | None
    name: str
    location: str
    ptype: str
    content_type: str | None = None
    all_params: tuple = field(default=(), compare=False)   # the endpoint's params (for the baseline body)
    raw_url: str = field(default="", compare=False)        # discovered URL, fragment/route preserved (for browser nav)

    @property
    def key(self) -> tuple:
        return (self.method, self.path_template, self.operation, self.name, self.location)

    def label(self) -> str:
        op = f" {self.operation}" if self.operation else ""
        return f"{self.method}{op} {self.path_template} [{self.location}:{self.name}]"


def baseline_value(ptype: str) -> str:
    return BASELINE.get(ptype, BASELINE_DEFAULT)


def _fill_path(url: str, params: list[dict]) -> str:
    for p in params:
        if p.get("location") == "path":
            url = url.replace("{" + p["name"] + "}", baseline_value(p.get("type", "string")))
    return url


def iter_points(ctx: Context, target: Target) -> Iterator[Point]:
    """Every injectable (endpoint, param) in scope for this target, deduped by key."""
    seen: set[tuple] = set()
    for a in ctx.assets:
        if a.kind != "endpoint":
            continue
        d = a.data
        if not d.get("url") or d.get("in_scope") is False:
            continue
        url = d["url"]
        if not url.startswith(target.base_url):
            continue
        method = (d.get("method") or "GET").upper()
        params = d.get("params") or []
        concrete = _strip_query(_fill_path(url, params))
        tpl = d.get("path_template") or urlsplit(url).path
        for p in params:
            name, loc = p.get("name"), p.get("location")
            if not name or loc not in INJECTABLE_LOCATIONS or name in SKIP_PARAM:
                continue
            pt = Point(method, concrete, tpl, d.get("api_type", "rest"), d.get("operation"),
                       name, loc, p.get("type", "string"), d.get("content_type"), tuple(sorted(
                           (q.get("name"), q.get("location"), q.get("type", "string")) for q in params)),
                       raw_url=url)
            if pt.key not in seen:
                seen.add(pt.key)
                yield pt


def _strip_query(url: str) -> str:
    u = urlsplit(url)
    return urlunsplit((u.scheme, u.netloc, u.path, "", ""))


def _request_kwargs(point: Point, value: str) -> dict:
    """Build the httpx kwargs that inject `value` at this point, others at baseline."""
    query, body, headers, cookies = {}, {}, {}, {}
    url = point.url
    for name, loc, ptype in point.all_params:
        v = value if (name == point.name and loc == point.location) else baseline_value(ptype)
        if loc == "query":
            query[name] = v
        elif loc == "body" or loc == "graphql_var":
            body[name] = v
        elif loc == "header":
            headers[name] = v
        elif loc == "cookie":
            cookies[name] = v
        elif loc == "path":
            url = url.replace("{" + name + "}", v)
    if point.location == "path":                      # path param may not be in all_params as {name}
        url = _inject_path(point, value)
    kw: dict = {}
    if query:
        kw["params"] = query
    if body:
        if point.content_type and "json" in point.content_type or point.api_type == "graphql":
            kw["json"] = body
        else:
            kw["data"] = body
    if headers:
        kw["headers"] = headers
    if cookies:
        kw["cookies"] = cookies
    return {"url": url, **kw}


def _inject_path(point: Point, value: str) -> str:
    """Append the value as the last path segment when the template has {name} we already filled."""
    u = urlsplit(point.url)
    base = u.path.rstrip("/")
    return urlunsplit((u.scheme, u.netloc, f"{base}/{value}", "", ""))


class AttackPlugin(Plugin):
    """Base for intrusive injection plugins. Subclasses set meta and implement attack()."""

    def applies_to(self, target: Target, ctx: Context) -> bool:
        from warden.plugins.recon._common import is_live
        return is_live(target, ctx) and any(True for _ in iter_points(ctx, target))

    def send(self, point: Point, value: str, ctx: Context, *, plugin: str | None = None,
             follow: bool = False, timeout: float | None = None, **extra) -> httpx.Response | None:
        kw = _request_kwargs(point, value)
        url = kw.pop("url")
        headers = {**kw.pop("headers", {}), **extra.pop("headers", {})}
        try:
            return ctx.http.request(point.method, url, plugin=plugin or self.meta.id, follow=follow,
                                    headers=headers or None, **kw, **extra)
        except OutOfScopeError:
            raise
        except httpx.HTTPError:
            return None

    def baseline(self, point: Point, ctx: Context) -> httpx.Response | None:
        cache = ctx.__dict__.setdefault("_attack_baseline", {})
        if point.key not in cache:
            cache[point.key] = self.send(point, baseline_value(point.ptype), ctx, plugin=self.meta.id + ".baseline")
        return cache[point.key]

    def run(self, target: Target, ctx: Context):
        from warden.core.plugin import PluginResult
        res = PluginResult()
        n = 0
        for point in iter_points(ctx, target):
            n += 1
            try:
                res.findings += self.attack(point, ctx) or []
            except OutOfScopeError:
                raise
            except Exception as exc:                 # one bad point must not stop the sweep
                res.errors.append(f"{self.meta.id} {point.label()}: {type(exc).__name__}: {str(exc)[:150]}")
        if ctx.log:
            ctx.log(f"{self.meta.id}: {n} injection points on {target.base_url}, {len(res.findings)} candidates")
        return res

    def attack(self, point: Point, ctx: Context) -> list[FindingOut]:
        raise NotImplementedError

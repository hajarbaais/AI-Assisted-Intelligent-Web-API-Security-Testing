"""Headless-browser crawler for SPAs (Member A, Sprint 2) - WSTG-INFO-06, INFO-07.

Playwright (Chromium, headless) explores the app like a user, once per session
(anonymous + each test account): pages, hash routes (#/login), links, safe clicks,
GET forms, and records every request the app makes (XHR / fetch / documents) as an
endpoint with its parameters, status, role and account (ADR-004 EndpointOut shape).

Scope enforcement - the browser can NEVER bypass WARDEN's firewall:
- every request (documents, scripts, XHR, fetch, fonts...) is intercepted with
  page.route() and SENT BY THE ScopedClient (guard, audit, rate limit, kill switch,
  per-session cookies); the browser only receives the answer (route.fulfill);
- out-of-scope or excluded requests are aborted and appear as BLOCKED in the audit;
- WebSockets out of scope are closed; service workers are blocked; redirects are
  returned to the browser and re-checked hop by hop.

Safe by design (intensity 'safe'): state-changing requests made by the app
(POST/PUT/PATCH/DELETE) are recorded as endpoints but NOT sent; buttons/links that
look destructive (logout, delete, pay...) are never clicked; only GET forms are submitted.
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from warden.auth.sessions import Session, cookie_domain, sessions_for
from warden.core.http import OutOfScopeError
from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import is_live

MAX_PAGES = 30                 # per session
MAX_CLICKS = 12                # per page
TIME_BUDGET_S = 150            # per session
NAV_TIMEOUT_MS = 20_000
UNSAFE_TEXT = re.compile(r"log ?out|sign ?out|delete|remove|destroy|erase|reset|pay|checkout|purchase|buy|"
                         r"order now|place order|confirm|submit|send|unsubscribe|deactivate|close account", re.I)
LONG_POLL = re.compile(r"/socket\.io/.*transport=polling|/sockjs-node/|/__webpack_hmr", re.I)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
STATIC_TYPES = {"script", "stylesheet", "image", "font", "media", "manifest", "texttrack"}
DROP_REQ_HEADERS = {"host", "content-length", "connection", "accept-encoding", "user-agent"}
DROP_RESP_HEADERS = {"content-encoding", "content-length", "transfer-encoding", "connection"}

LINKS_JS = """() => {
  const out = new Set();
  document.querySelectorAll('a[href], [routerlink], [ng-reflect-router-link]').forEach(e => {
    const h = e.getAttribute('href') || e.getAttribute('routerlink') || e.getAttribute('ng-reflect-router-link');
    if (h) out.add(h);
  });
  return Array.from(out).slice(0, 200);
}"""
CLICKABLE_JS = """() => Array.from(document.querySelectorAll(
    'button, [role=button], [role=menuitem], [role=tab], mat-list-item, .mat-mdc-menu-item'))
  .filter(e => e.offsetParent !== null && !e.disabled)
  .map((e, i) => { e.setAttribute('data-warden-click', String(i));
                   return [String(i), (e.innerText || e.getAttribute('aria-label') || '').trim().slice(0, 60)]; })
  .slice(0, 60)"""
FORMS_JS = """() => Array.from(document.forms).map(f => ({
  action: f.getAttribute('action') || '', method: (f.getAttribute('method') || 'GET').toUpperCase(),
  fields: Array.from(f.elements).filter(e => e.name).map(e => ({name: e.name, type: e.type || 'text'}))
})).slice(0, 20)"""


def _settle(page, timeout_ms: int = 5000) -> None:
    """Best effort: wait for the app's XHRs, but never block on a connection that stays open."""
    try:
        page.wait_for_load_state("networkidle", timeout=timeout_ms)
    except Exception:
        pass


def _params_from(url: str, method: str, body: bytes | None, ctype: str) -> list[dict]:
    params = [{"name": k, "location": "query", "type": "unknown", "required": None, "example": None}
              for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    if body:
        if "json" in ctype:
            try:
                doc = json.loads(body)
            except ValueError:
                doc = None
            if isinstance(doc, dict):
                for k, v in doc.items():
                    t = "boolean" if isinstance(v, bool) else "integer" if isinstance(v, int) else \
                        "number" if isinstance(v, float) else "string" if isinstance(v, str) else \
                        "array" if isinstance(v, list) else "object"
                    params.append({"name": k, "location": "body", "type": t, "required": None, "example": None})
        elif "form" in ctype:
            for k, _ in parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True):
                params.append({"name": k, "location": "body", "type": "unknown", "required": None, "example": None})
    return params


def _strip_fragment(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path, p.query, ""))


def _audit_websocket(http, plugin_id: str, ws_url: str) -> bool:
    """Scope-check a WebSocket, record the decision in the audit trail, and say
    whether the browser may open it. An allowed WS connects browser->server
    directly, so it is logged here (it is not rate-limited by the ScopedClient),
    and the kill switch closes it like any other request."""
    decision = http.guard.check(ws_url.replace("ws", "http", 1))
    if not decision.allowed:
        http.audit(plugin_id, "WS", ws_url, False, decision.reason)
        return False
    if http.stopped.is_set():
        http.audit(plugin_id, "WS", ws_url, False, "scan stopped (kill switch)")
        return False
    http.audit(plugin_id, "WS", ws_url, True, "in scope (direct passthrough, not rate-limited)")
    return True


def open_context(browser, s: Session, base_url: str, rec: "_Recorder", purpose: str = "crawler"):
    """Browser context logged in as session `s`, every request routed through `rec` (= ScopedClient).
    Shared by the crawler and the workflow recorder."""
    bctx = browser.new_context(service_workers="block", ignore_https_errors=True,
                               user_agent=f"WARDEN/0.1 (authorized security test; {purpose})")
    host = urlsplit(base_url).hostname
    cookies = [{"name": c.name, "value": c.value, "domain": host, "path": "/"} for c in s.jar.jar
               if c.domain in (host, cookie_domain(base_url), "." + (host or ""))]
    if cookies:
        bctx.add_cookies(cookies)
    script = []
    ls_key = s.recipe.get("local_storage")            # SPA that keeps its token in localStorage
    token = (s.headers.get(s.recipe.get("header", "Authorization")) or "").removeprefix(s.recipe.get("prefix", "Bearer "))
    if ls_key and token:
        script.append(f"localStorage.setItem({json.dumps(ls_key)}, {json.dumps(token)});")
    for k, v in (getattr(s, "storage", None) or {}).items():   # login values the SPA keeps (Juice Shop: bid)
        script.append(f"sessionStorage.setItem({json.dumps(k)}, {json.dumps(v)});")
    if script:
        bctx.add_init_script("try { " + " ".join(script) + " } catch (e) {}")
    bctx.route("**/*", rec.handle)
    bctx.route_web_socket(
        re.compile(".*"),
        lambda ws: ws.connect_to_server() if _audit_websocket(s.http, rec.pid, ws.url) else ws.close(),
    )
    return bctx


class _Recorder:
    """Route handler: sends every browser request through the session (= ScopedClient)."""

    def __init__(self, session: Session, plugin_id: str, safe: bool, keep_exchanges: bool = False):
        self.s, self.pid, self.safe = session, plugin_id, safe
        self.endpoints: dict[tuple[str, str], dict] = {}
        self.blocked: list[str] = []
        self.not_sent: list[str] = []
        # full request/response pairs, in order (workflow recorder); None = not kept (crawler)
        self.exchanges: list[dict] | None = [] if keep_exchanges else None
        self.action: str | None = None          # UI action that triggered the next requests

    def keep(self, method, url, rtype, headers, body, status=None, resp_headers=None, resp_body=None, sent=True):
        if self.exchanges is None or rtype in STATIC_TYPES or rtype == "document":
            return
        self.exchanges.append({"method": method, "url": url, "req_headers": dict(headers), "req_body": body,
                               "status": status, "resp_headers": dict(resp_headers or {}),
                               "resp_body": (resp_body or b"")[:200_000], "sent": sent, "action": self.action})

    def record(self, method, url, rtype, body, ctype, status, resp_ctype, sent=True):
        if rtype in STATIC_TYPES:
            return
        key = (method, _strip_fragment(url))
        if key in self.endpoints:
            return
        self.endpoints[key] = {
            "method": method, "url": key[1], "path_template": None,
            "api_type": "page" if rtype == "document" else "rest", "source": "crawl",
            "params": _params_from(url, method, body, ctype), "status": status, "content_type": resp_ctype,
            "role": self.s.role, "account": self.s.account, "auth_required": None, "in_scope": True,
            "resource_type": rtype, "sent": sent}

    def record_route(self, url: str) -> None:
        """A visited client-side route (http://x/#/search): the server never sees the '#/...' part."""
        if "#" not in url or ("GET", url) in self.endpoints:
            return
        self.endpoints[("GET", url)] = {
            "method": "GET", "url": url, "path_template": None, "api_type": "page", "source": "crawl",
            "params": [], "status": None, "content_type": "text/html", "role": self.s.role,
            "account": self.s.account, "auth_required": None, "in_scope": True,
            "resource_type": "route", "sent": True}

    def handle(self, route) -> None:
        req = route.request
        method, url = req.method.upper(), req.url
        if not self.s.http.guard.check(url, method).allowed:
            self.s.http.audit(self.pid, method, url, False, self.s.http.guard.check(url, method).reason)
            self.blocked.append(f"{method} {url}")
            route.abort("blockedbyclient")
            return
        if LONG_POLL.search(url):                 # socket.io / SSE keep-alive: record once, never wait on it
            self.record(method, url.split("?")[0], "xhr", None, "", None, None, sent=False)
            route.abort("blockedbyclient")
            return
        body = req.post_data_buffer
        headers = {k: v for k, v in req.headers.items() if k.lower() not in DROP_REQ_HEADERS}
        ctype = headers.get("content-type", "")
        if self.safe and method not in SAFE_METHODS:
            self.record(method, url, req.resource_type, body, ctype, None, None, sent=False)
            self.keep(method, url, req.resource_type, headers, body, sent=False)
            self.not_sent.append(f"{method} {url}")
            route.abort("blockedbyclient")      # recorded, not sent: no state change in 'safe' mode
            return
        try:
            r = self.s.request(method, url, plugin=self.pid, follow=False, headers=headers,
                               content=body or None, max_bytes=8_000_000)
        except OutOfScopeError:
            self.blocked.append(f"{method} {url}")
            route.abort("blockedbyclient")
            return
        except Exception:
            route.abort("failed")
            return
        self.record(method, url, req.resource_type, body, ctype, r.status_code, r.headers.get("content-type"))
        self.keep(method, url, req.resource_type, headers, body, r.status_code, r.headers, r.content)
        route.fulfill(status=r.status_code, body=r.content,
                      headers={k: v for k, v in r.headers.multi_items() if k.lower() not in DROP_RESP_HEADERS})


@register
class Crawler(Plugin):
    meta = PluginMeta(id="recon.crawler", name="SPA crawler (headless browser)", category="recon",
                      wstg=("WSTG-INFO-06", "WSTG-INFO-07"),
                      description="Explores the app in headless Chromium per role; every browser request goes "
                                  "through the scope firewall; records XHR/fetch endpoints.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        if not is_live(target, ctx):
            return False
        try:
            import playwright  # noqa: F401
        except ImportError:
            return False
        return True

    def run(self, target: Target, ctx: Context) -> PluginResult:
        from playwright.sync_api import Error as PwError
        from playwright.sync_api import sync_playwright

        res = PluginResult()
        mgr = sessions_for(target.base_url, ctx)
        sessions = getattr(mgr, "active", mgr.sessions[:1])
        safe = ctx.scope.get("intensity", "safe") == "safe"
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
            try:
                for s in sessions:
                    try:
                        rec = self._crawl(browser, s, target, ctx, safe)
                    except PwError as exc:
                        res.errors.append(f"crawler ({s.account or 'anonymous'}): {str(exc)[:200]}")
                        continue
                    for e in rec.endpoints.values():
                        res.assets.append(AssetOut(kind="endpoint", data=e,
                                                   value=f"{e['method']} {e['url']} as {s.account or 'anonymous'}"))
                    if ctx.log:
                        ctx.log(f"crawler {target.base_url} as {s.account or 'anonymous'}: {len(rec.endpoints)} "
                                f"endpoints, {len(rec.blocked)} blocked by scope, {len(rec.not_sent)} unsafe not sent")
            finally:
                browser.close()
        return res

    def _crawl(self, browser, s: Session, target: Target, ctx: Context, safe: bool) -> _Recorder:
        rec = _Recorder(s, self.meta.id, safe)
        bctx = open_context(browser, s, target.base_url, rec, purpose="crawler")
        try:
            page = bctx.new_page()
            page.set_default_timeout(NAV_TIMEOUT_MS)
            start = time.monotonic()
            queue, seen = [target.base_url + "/"], set()
            while queue and len(seen) < MAX_PAGES and time.monotonic() - start < TIME_BUDGET_S:
                url = queue.pop(0)
                if url in seen or not s.http.guard.check(url).allowed:
                    continue
                seen.add(url)
                try:
                    page.goto(url, wait_until="load", timeout=NAV_TIMEOUT_MS)
                except Exception:
                    continue
                _settle(page)
                rec.record_route(page.url)
                for link in self._links(page, target):
                    if link not in seen and link not in queue:
                        queue.append(link)
                self._submit_get_forms(page, target, rec)
                self._safe_clicks(page, target, queue, seen, start)
        finally:
            bctx.close()
        return rec

    def _links(self, page, target: Target) -> list[str]:
        out = []
        try:
            hrefs = page.evaluate(LINKS_JS)
        except Exception:
            return out
        for h in hrefs:
            if h.startswith(("javascript:", "mailto:", "tel:", "data:")):
                continue
            if h.startswith("#") or h.startswith("/#"):
                u = target.base_url + "/" + h.lstrip("/")
            else:
                u = urljoin(page.url, h)
            if u.startswith(target.base_url) and not UNSAFE_TEXT.search(u):
                out.append(u)
        return out

    def _submit_get_forms(self, page, target: Target, rec: _Recorder) -> None:
        try:
            forms = page.evaluate(FORMS_JS)
        except Exception:
            return
        for f in forms:
            action = urljoin(page.url, f["action"] or page.url)
            params = [{"name": x["name"], "location": "query" if f["method"] == "GET" else "body",
                       "type": "file" if x["type"] == "file" else "unknown", "required": None, "example": None}
                      for x in f["fields"] if x["type"] not in ("submit", "button")]
            key = (f["method"], _strip_fragment(action))
            if key not in rec.endpoints and action.startswith(target.base_url):
                rec.endpoints[key] = {"method": f["method"], "url": key[1], "path_template": None, "api_type": "rest",
                                      "source": "crawl", "params": params, "status": None, "content_type": None,
                                      "role": rec.s.role, "account": rec.s.account, "auth_required": None,
                                      "in_scope": True, "resource_type": "form", "sent": False}

    def _safe_clicks(self, page, target: Target, queue: list, seen: set, start: float) -> None:
        try:
            items = page.evaluate(CLICKABLE_JS)
        except Exception:
            return
        origin = page.url
        clicks = 0
        for idx, text in items:
            if clicks >= MAX_CLICKS or time.monotonic() - start > TIME_BUDGET_S:
                break
            if not text or UNSAFE_TEXT.search(text):
                continue
            try:
                page.click(f"[data-warden-click='{idx}']", timeout=2000)
            except Exception:
                continue
            _settle(page, 3000)
            clicks += 1
            if page.url != origin:
                if page.url.startswith(target.base_url) and page.url not in seen and page.url not in queue:
                    queue.append(page.url)
                try:
                    page.goto(origin, wait_until="load", timeout=NAV_TIMEOUT_MS)
                    _settle(page, 3000)
                    page.evaluate(CLICKABLE_JS)      # re-tag elements after navigation back
                except Exception:
                    break

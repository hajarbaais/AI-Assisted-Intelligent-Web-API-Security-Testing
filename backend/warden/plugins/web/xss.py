"""Reflected, DOM-based and stored XSS (Member A, Sprint 3, epic E6).

WSTG-INPV-01 (reflected), WSTG-CLNT-01 (DOM) - CWE-79 - OWASP A03:2021.

The payload calls alert() with a unique token. A candidate is VERIFIED only when a
real headless browser actually runs it (a JS dialog carrying our token fires):

  (A) server-reflected: the server echoes the payload raw -> proven by loading the
      response HTML in the browser (set_content);
  (B) DOM-based (SPA): the payload sits in the URL and is rendered client-side
      -> proven by navigating the browser to the URL (e.g. Juice Shop #/search?q=);
  (C) stored: a write request saves the payload and a later page shows it.

Without a browser (CI) a raw, unencoded reflection is reported as 'probable'.
Every HTTP request goes through the ScopedClient; the browser proof is scope-guarded
(out-of-scope sub-resources are aborted) and never triggers blocking dialogs
(Playwright auto-dismisses them).
"""
from __future__ import annotations

import re
import secrets as _secrets
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from warden.attack.base import AttackPlugin, Point, iter_points
from warden.core.plugin import Context, FindingOut, PluginMeta, Target, register

WRITE_METHODS = {"POST", "PUT", "PATCH"}
MAX_STORED_PAGES = 12
SIG_PREFIX = "WARDENxss:"

_SECRET_QS = re.compile(r"token|key|secret|pass|pwd|auth|session|sig|bearer|otp|api[_-]?key|jwt", re.I)

_PLAYWRIGHT = None


def _shared_playwright():
    """Start the Playwright driver once per process and reuse it: repeatedly
    starting/stopping the sync API in one process is fragile and can fail."""
    global _PLAYWRIGHT
    if _PLAYWRIGHT is None:
        from playwright.sync_api import sync_playwright
        _PLAYWRIGHT = sync_playwright().start()
    return _PLAYWRIGHT


def _token() -> str:
    return "wx" + _secrets.token_hex(4)


def _payload(token: str) -> str:
    # breaks out of a double-quoted attribute or sits in HTML text; alert carries the token
    return f"\"><img src=x onerror=alert('{SIG_PREFIX}{token}')>"


def _raw_marker(token: str) -> str:
    # the dangerous part that must appear UNencoded; if < or " are entity-encoded this won't match
    return f"onerror=alert('{SIG_PREFIX}{token}')"


def _mask_url(url) -> str:
    try:
        u = urlsplit(str(url))
    except ValueError:
        return str(url)
    netloc = ("***@" + u.netloc.rsplit("@", 1)[1]) if "@" in u.netloc else u.netloc
    q = [(k, "***" if _SECRET_QS.search(k) else v) for k, v in parse_qsl(u.query, keep_blank_values=True)]
    return urlunsplit((u.scheme, netloc, u.path, urlencode(q, safe="*"), u.fragment))


def _evidence(resp, note: str = "") -> dict:
    if resp is None:
        return {"request": "", "response": "", "note": note or "no response"}
    req = resp.request
    return {"request": f"{req.method} {_mask_url(req.url)}",
            "response": f"HTTP {resp.status_code}\n{resp.text[:800]}", "note": note}


@register
class Xss(AttackPlugin):
    meta = PluginMeta(id="web.xss", name="Cross-Site Scripting (XSS)", category="web_vulns",
                      intensity="intrusive", wstg=("WSTG-INPV-01", "WSTG-CLNT-01"),
                      description="Reflected, DOM-based and stored XSS, proven by a real headless browser.")

    # ---------------- browser lifecycle (one browser per run) ----------------
    def run(self, target: Target, ctx: Context):
        self._browser = None
        self._browser_ok = None                 # None=untried, True/False once we know
        try:
            return super().run(target, ctx)
        finally:
            self._teardown()

    def _ensure_browser(self):
        if self._browser_ok is False:
            return None
        if self._browser is not None:
            return self._browser
        try:
            self._browser = _shared_playwright().chromium.launch(headless=True)
            self._browser_ok = True
        except Exception:
            self._browser_ok = False
            self._browser = None
        return self._browser

    def _teardown(self):
        try:
            if self._browser is not None:
                self._browser.close()      # close the browser; the driver stays up for the process
        except Exception:
            pass
        self._browser = None

    def _run_in_browser(self, token: str, ctx: Context, *, html: str | None = None,
                        url: str | None = None):
        """Return True/False if the payload ran (token dialog fired), or None if no browser.
        html -> load the server response; url -> navigate (scope-guarded)."""
        b = self._ensure_browser()
        if b is None:
            return None
        if url is not None and not ctx.http.guard.check(url).allowed:
            return None
        hits: list[str] = []
        bctx = b.new_context(ignore_https_errors=True)
        page = bctx.new_page()
        page.on("dialog", lambda d: (hits.append(d.message), d.dismiss()))
        if url is not None:                      # keep the live browser inside scope
            page.route("**/*", lambda r: r.continue_() if ctx.http.guard.check(r.request.url).allowed
                       else r.abort())
        else:                                    # offline proof: no network at all
            page.route("**/*", lambda r: r.abort())
        try:
            if url is not None:
                page.goto(url, wait_until="domcontentloaded", timeout=20000)
                budget = 8000                    # SPA render can be slow under load
            else:
                page.set_content(html or "", wait_until="domcontentloaded")
                budget = 2000
            waited = 0
            while waited < budget and not hits:  # stop as soon as our dialog fires
                page.wait_for_timeout(250)
                waited += 250
        except Exception:
            pass
        finally:
            try:
                bctx.close()
            except Exception:
                pass
        return any((SIG_PREFIX + token) in m for m in hits)

    # ---------------- the attack ----------------
    def attack(self, point: Point, ctx: Context) -> list[FindingOut]:
        token = _token()
        payload = _payload(token)
        out: list[FindingOut] = []

        resp = self.send(point, payload, ctx, plugin=self.meta.id)
        if resp is not None and _raw_marker(token) in resp.text:
            executed = self._run_in_browser(token, ctx, html=resp.text)
            out.append(self._finding(point, token, "reflected", resp, executed))
        elif point.method == "GET" and point.location == "query":
            nav = self._nav_url(point, payload)
            if self._run_in_browser(token, ctx, url=nav) is True:
                out.append(self._finding(point, token, "DOM-based reflected", resp, True, nav_url=nav))

        if point.method in WRITE_METHODS:
            stored = self._check_stored(point, token, ctx)
            if stored is not None:
                out.append(stored)
        return out

    def _nav_url(self, point: Point, payload: str) -> str:
        raw = point.raw_url or point.url
        tail = raw.split("#", 1)[-1] if "#" in raw else raw     # a '?' after the SPA route counts too
        sep = "&" if "?" in tail else "?"
        return f"{raw}{sep}{quote(point.name)}={quote(payload, safe='')}"

    def _check_stored(self, point: Point, token: str, ctx: Context):
        # the payload was already sent to the write endpoint above; now look for it persisted
        marker = _raw_marker(token)
        for url in self._display_candidates(ctx):
            try:
                r = ctx.http.get(url, plugin=self.meta.id + ".read", follow=True)
            except Exception:
                continue
            if r is not None and marker in r.text:
                executed = self._run_in_browser(token, ctx, html=r.text)
                return self._finding(point, token, "stored", r, executed, shown_at=url)
        return None

    def _display_candidates(self, ctx: Context) -> list[str]:
        urls: list[str] = []
        for a in ctx.assets:
            if a.kind != "endpoint":
                continue
            d = a.data
            if (d.get("method") or "GET").upper() != "GET" or d.get("in_scope") is False:
                continue
            u = d.get("url")
            if u and u not in urls:
                urls.append(u)
        return urls[:MAX_STORED_PAGES]

    def _finding(self, point: Point, token: str, kind: str, resp, executed, *,
                 nav_url: str | None = None, shown_at: str | None = None) -> FindingOut:
        verified = executed is True
        where = shown_at or nav_url or point.url
        if verified:
            note = "VERIFIED: a headless browser ran the payload (alert carrying our token fired)."
            desc = (f"A real browser executed our injected script: a JavaScript dialog carrying the unique "
                    f"token '{SIG_PREFIX}{token}' fired. The '{point.name}' {point.location} parameter of "
                    f"{point.method} {point.path_template} is {kind} XSS.")
        else:
            note = "PROBABLE: raw reflection seen but no browser proof (Playwright/Chromium unavailable)."
            desc = (f"The XSS payload was reflected unencoded for the '{point.name}' {point.location} parameter "
                    f"of {point.method} {point.path_template}, but a browser could not confirm execution.")
        ev = [_evidence(resp, note)]
        if nav_url:
            ev.append({"request": f"GET {_mask_url(nav_url)}",
                       "response": "(rendered in a headless browser; dialog with our token fired)",
                       "note": "navigation URL used for the browser proof"})
        return FindingOut(
            title=f"{kind.capitalize()} XSS in '{point.name}'",
            severity="high", url=where, status="verified" if verified else "probable",
            description=desc,
            remediation=("Context-encode user input on output (HTML/attribute/JS), set a strict "
                         "Content-Security-Policy, and rely on framework auto-escaping (avoid innerHTML / "
                         "bypassSecurityTrust* with untrusted data)."),
            wstg=list(self.meta.wstg), cwe=[79], owasp=["A03:2021-Injection"],
            evidence=ev,
            data={"parameter": point.name, "location": point.location, "method": point.method,
                  "kind": kind, "token": token, "payload": _payload(token)})

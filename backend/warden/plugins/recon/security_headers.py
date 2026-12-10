"""Security headers, cookie flags and CORS (Member A).

WSTG-CONF-07 (HSTS), WSTG-CONF-12 (CSP), WSTG-CLNT-09 (clickjacking),
WSTG-SESS-02 (cookie attributes), WSTG-CLNT-07 (CORS).
Passive on the home page, plus one request with a foreign Origin header to
see if CORS reflects any origin. One finding per problem and per host.
"""
from __future__ import annotations

import re

import httpx

from warden.core.plugin import Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import evidence, finding, home, is_live

FOREIGN_ORIGIN = "https://warden-cors-check.invalid"
HSTS_MIN_AGE = 15_552_000          # 180 days
SESSION_COOKIE = re.compile(r"sess|sid|token|auth|jwt|login|remember", re.I)


def _is_html(r: httpx.Response) -> bool:
    return "html" in r.headers.get("content-type", "").lower()


def check_headers(r: httpx.Response, https: bool) -> list[dict]:
    """Pure check of one response. Returns finding kwargs (easy to unit test)."""
    h = r.headers
    out: list[dict] = []
    csp = h.get("content-security-policy", "")
    if https:
        hsts = h.get("strict-transport-security")
        if not hsts:
            out.append(dict(title="Missing HSTS header", severity="low", wstg=["WSTG-CONF-07"], cwe=[319],
                            owasp=["A05:2021"],
                            description="Strict-Transport-Security is not set, so a browser may still connect "
                                        "over plain HTTP and be downgraded by a network attacker.",
                            remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."))
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if not m or int(m.group(1)) < HSTS_MIN_AGE:
                out.append(dict(title="HSTS max-age too short", severity="info", wstg=["WSTG-CONF-07"],
                                cwe=[319], owasp=["A05:2021"],
                                description=f"Strict-Transport-Security is '{hsts}' (less than 180 days).",
                                remediation="Use max-age of at least 31536000 (1 year)."))
    if _is_html(r):
        if not csp:
            out.append(dict(title="Missing Content-Security-Policy", severity="low", wstg=["WSTG-CONF-12"],
                            cwe=[693], owasp=["A05:2021"],
                            description="No Content-Security-Policy: an XSS flaw would run any script.",
                            remediation="Define a CSP, e.g. \"default-src 'self'; object-src 'none'; "
                                        "frame-ancestors 'self'\"."))
        elif re.search(r"(script-src|default-src)[^;]*'unsafe-(inline|eval)'", csp):
            out.append(dict(title="Weak Content-Security-Policy (unsafe-inline/unsafe-eval)", severity="info",
                            wstg=["WSTG-CONF-12"], cwe=[693], owasp=["A05:2021"],
                            description=f"The CSP allows inline or eval'd scripts: '{csp[:200]}'.",
                            remediation="Remove 'unsafe-inline' / 'unsafe-eval'; use nonces or hashes."))
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            out.append(dict(title="Clickjacking: page can be framed", severity="low", wstg=["WSTG-CLNT-09"],
                            cwe=[1021], owasp=["A05:2021"],
                            description="Neither X-Frame-Options nor CSP frame-ancestors is set, so another "
                                        "site can load this page in an invisible frame.",
                            remediation="Add 'X-Frame-Options: DENY' or CSP \"frame-ancestors 'self'\"."))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(dict(title="Missing X-Content-Type-Options: nosniff", severity="info", wstg=["WSTG-CONF-12"],
                        cwe=[693], owasp=["A05:2021"],
                        description="Without 'nosniff' a browser may guess the content type of a response "
                                    "(MIME sniffing) and run it as script.",
                        remediation="Add 'X-Content-Type-Options: nosniff'."))
    if "referrer-policy" not in h:
        out.append(dict(title="Missing Referrer-Policy", severity="info", wstg=["WSTG-CONF-12"], cwe=[200],
                        owasp=["A05:2021"],
                        description="Full URLs (with tokens in query strings) can leak to other sites "
                                    "through the Referer header.",
                        remediation="Add 'Referrer-Policy: strict-origin-when-cross-origin'."))
    return out


def check_cookies(r: httpx.Response, https: bool) -> list[dict]:
    out: list[dict] = []
    for raw in r.headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        attrs = {a.strip().split("=", 1)[0].lower() for a in raw.split(";")[1:]}
        problems = []
        sensitive = bool(SESSION_COOKIE.search(name))
        if "httponly" not in attrs and sensitive:
            problems.append("HttpOnly")
        if "secure" not in attrs and https:
            problems.append("Secure")
        if "samesite" not in attrs:
            problems.append("SameSite")
        if problems:
            out.append(dict(
                title=f"Cookie '{name}' without {', '.join(problems)}",
                severity="low" if sensitive and ("HttpOnly" in problems or "Secure" in problems) else "info",
                wstg=["WSTG-SESS-02"], cwe=[1004] if "HttpOnly" in problems else [614],
                owasp=["A05:2021"],
                description=f"Set-Cookie: {raw[:200]}. Missing attributes: {', '.join(problems)}. "
                            "HttpOnly stops JavaScript (XSS) from reading it, Secure keeps it off plain "
                            "HTTP, SameSite limits cross-site requests (CSRF).",
                remediation="Set the cookie with '; HttpOnly; Secure; SameSite=Lax' (or Strict).",
                data={"cookie": name, "missing": problems}))
    return out


def check_cors(r: httpx.Response) -> list[dict]:
    acao = r.headers.get("access-control-allow-origin", "")
    creds = r.headers.get("access-control-allow-credentials", "").lower() == "true"
    if acao == FOREIGN_ORIGIN or acao == "null":
        return [dict(title="CORS reflects any origin" + (" with credentials" if creds else ""),
                     severity="high" if creds else "low", wstg=["WSTG-CLNT-07"], cwe=[942], owasp=["A05:2021"],
                     description=f"A request with 'Origin: {FOREIGN_ORIGIN}' got 'Access-Control-Allow-Origin: "
                                 f"{acao}'" + (" and 'Access-Control-Allow-Credentials: true': any website can "
                                               "read this site's responses as the logged-in victim."
                                               if creds else "."),
                     remediation="Allow only a fixed list of trusted origins; never reflect the Origin header.")]
    if acao == "*":
        return [dict(title="CORS allows any origin (*)", severity="info", wstg=["WSTG-CLNT-07"], cwe=[942],
                     owasp=["A05:2021"],
                     description="'Access-Control-Allow-Origin: *' lets any site read public responses. "
                                 "Acceptable for public data only.",
                     remediation="Restrict the allowed origins if the API returns user data.")]
    return []


@register
class SecurityHeaders(Plugin):
    meta = PluginMeta(id="recon.security_headers", name="Security headers, cookies, CORS", category="recon",
                      wstg=("WSTG-CONF-07", "WSTG-CONF-12", "WSTG-CLNT-07", "WSTG-CLNT-09", "WSTG-SESS-02"),
                      description="Checks HSTS, CSP, framing, nosniff, referrer policy, cookie flags and CORS.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return is_live(target, ctx)

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        r = home(target, ctx, self.meta.id)
        if r is None:
            return res
        https = str(r.url).startswith("https://")
        items = [(i, r) for i in check_headers(r, https) + check_cookies(r, https)]
        try:
            c = ctx.http.get(target.base_url + "/", headers={"Origin": FOREIGN_ORIGIN},
                             plugin=self.meta.id, follow=False)
            items += [(i, c) for i in check_cors(c)]
        except httpx.HTTPError as exc:
            res.errors.append(f"CORS check failed: {type(exc).__name__}")
        for kw, resp in items:
            res.findings.append(finding(url=str(resp.url), evidence_=[evidence(resp, kw["title"])], **kw))
        return res

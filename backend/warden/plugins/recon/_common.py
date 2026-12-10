"""Helpers shared by the recon plugins (Member A).

- home(): the target's home page is fetched ONCE per scan and reused by every
  plugin (fewer requests, rate limit respected).
- evidence(): raw request/response summary stored with each finding.
- finding(): builds a FindingOut with the OWASP 2021 tag of its CWE family.
"""
from __future__ import annotations

import httpx

from warden.core.plugin import Context, FindingOut, Target

MAX_BODY_EVIDENCE = 600


def home(target: Target, ctx: Context, plugin_id: str) -> httpx.Response | None:
    """GET <base_url>/ once per scan; None if the host does not answer.
    OutOfScopeError is NOT caught: the runner logs it (plugin contract)."""
    cache: dict = ctx.__dict__.setdefault("_home_cache", {})
    if target.base_url not in cache:
        try:
            cache[target.base_url] = ctx.http.get(target.base_url + "/", plugin=plugin_id)
        except httpx.HTTPError:
            cache[target.base_url] = None
    return cache[target.base_url]


def is_live(target: Target, ctx: Context) -> bool:
    cache: dict = ctx.__dict__.get("_home_cache", {})
    return cache.get(target.base_url, True) is not None   # unknown yet = try


SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key",
                  "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token"}


def _mask_header(name: str, value: str) -> str:
    """Session secrets never go into evidence: 'Bearer eyJhbGciOi...' -> 'Bearer eyJh…(masked)'."""
    if name.lower() not in SECRET_HEADERS:
        return value
    if name.lower() in ("cookie", "set-cookie"):
        parts = []
        for c in value.split(";"):
            k, eq, v = c.partition("=")
            keep = k.strip().lower() in ("path", "domain", "expires", "max-age", "samesite", "secure", "httponly")
            parts.append(c if not eq or keep else f"{k}={v.strip()[:4]}…(masked)")
        return ";".join(parts)
    scheme, _, tok = value.partition(" ")
    return f"{scheme} {tok[:4]}…(masked)" if tok else f"{value[:4]}…(masked)"


def evidence(resp: httpx.Response, note: str = "", body: bool = False) -> dict:
    req = resp.request
    req_txt = f"{req.method} {req.url}\n" + "\n".join(f"{k}: {_mask_header(k, v)}" for k, v in req.headers.items())
    resp_txt = f"HTTP {resp.status_code}\n" + "\n".join(f"{k}: {_mask_header(k, v)}"
                                                         for k, v in resp.headers.multi_items())
    if body:
        resp_txt += "\n\n" + resp.text[:MAX_BODY_EVIDENCE]
    return {"request": req_txt, "response": resp_txt, "note": note}


def finding(title: str, severity: str, url: str, description: str, *, wstg: list[str], cwe: list[int],
            owasp: list[str], remediation: str, evidence_: list[dict] | None = None,
            data: dict | None = None) -> FindingOut:
    return FindingOut(title=title, severity=severity, url=url, description=description,
                      remediation=remediation, wstg=wstg, cwe=cwe, owasp=owasp,
                      evidence=evidence_ or [], data=data or {})

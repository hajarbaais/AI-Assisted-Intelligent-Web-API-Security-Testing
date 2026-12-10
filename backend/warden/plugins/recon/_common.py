"""Helpers shared by the recon plugins (Member A).

- home(): the target's home page is fetched ONCE per scan and reused by every
  plugin (fewer requests, rate limit respected).
- evidence(): raw request/response summary stored with each finding.
- finding(): builds a FindingOut with the OWASP 2021 tag of its CWE family.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from warden.core.plugin import Context, FindingOut, Target

MAX_BODY_EVIDENCE = 600

# Query-string keys whose value is a secret and must not reach a report.
_SECRET_QS = re.compile(
    r"token|key|secret|pass(word|wd)?|pwd|auth|session|sid|sig|signature|"
    r"access|refresh|bearer|otp|code|api[_-]?key|jwt",
    re.I,
)


def mask_url(url) -> str:
    """Redact userinfo and secret-looking query values so a ?token=... never
    lands in the stored evidence. Local stand-in for core.secrets.mask_url
    (Member B, PR #1); switch to that once it is merged."""
    try:
        parts = urlsplit(str(url))
    except ValueError:
        return str(url)
    netloc = parts.netloc
    if "@" in netloc:                                  # user:pass@host
        netloc = "***@" + netloc.rsplit("@", 1)[1]
    q = [(k, "***" if _SECRET_QS.search(k) else v)
         for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, netloc, parts.path, urlencode(q, safe="*"), parts.fragment))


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


def evidence(resp: httpx.Response, note: str = "", body: bool = False) -> dict:
    req = resp.request
    req_txt = f"{req.method} {mask_url(req.url)}\n" + "\n".join(f"{k}: {v}" for k, v in req.headers.items())
    resp_txt = f"HTTP {resp.status_code}\n" + "\n".join(f"{k}: {v}" for k, v in resp.headers.multi_items())
    if body:
        resp_txt += "\n\n" + resp.text[:MAX_BODY_EVIDENCE]
    return {"request": req_txt, "response": resp_txt, "note": note}


def finding(title: str, severity: str, url: str, description: str, *, wstg: list[str], cwe: list[int],
            owasp: list[str], remediation: str, evidence_: list[dict] | None = None,
            data: dict | None = None) -> FindingOut:
    return FindingOut(title=title, severity=severity, url=url, description=description,
                      remediation=remediation, wstg=wstg, cwe=cwe, owasp=owasp,
                      evidence=evidence_ or [], data=data or {})

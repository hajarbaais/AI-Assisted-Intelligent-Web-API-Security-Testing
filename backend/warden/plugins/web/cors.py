"""CORS misconfiguration (Member A, Sprint 3) - WSTG-CLNT-07, CWE-942/CWE-346, OWASP A05:2021.

Sends a crafted Origin header and reads Access-Control-Allow-Origin / -Credentials:
- reflects our arbitrary Origin + allows credentials -> critical (any site can read
  authenticated responses);
- reflects our arbitrary Origin (no creds) -> high;
- Access-Control-Allow-Origin: * with credentials -> medium (invalid, still a leak risk);
- '*' (no creds) or 'null' reflected -> low (note).

Only adds one request per endpoint; it changes nothing on the server, so it is 'safe'.
"""
from __future__ import annotations

from warden.core.http import OutOfScopeError
from warden.core.plugin import Context, FindingOut, Plugin, PluginMeta, PluginResult, Target, register

EVIL_ORIGIN = "https://warden-evil.example"
_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}


@register
class Cors(Plugin):
    meta = PluginMeta(id="web.cors", name="CORS misconfiguration", category="web_vulns",
                      intensity="safe", wstg=("WSTG-CLNT-07",),
                      description="Checks Access-Control-Allow-Origin/Credentials for unsafe reflection.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        from warden.plugins.recon._common import is_live
        return is_live(target, ctx)

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        urls, seen = [target.base_url + "/"], set()
        for a in ctx.assets:
            if a.kind == "endpoint":
                u = a.data.get("url", "")
                if u.startswith(target.base_url):
                    urls.append(u)
        best = None
        for url in urls:
            key = url.split("?")[0].split("#")[0]
            if key in seen:
                continue
            seen.add(key)
            if len(seen) > 15:
                break
            try:
                r = ctx.http.get(url, plugin=self.meta.id, headers={"Origin": EVIL_ORIGIN}, follow=False)
            except OutOfScopeError:
                raise
            except Exception:
                continue
            if r is None:
                continue
            f = self._judge(url, r.headers.get("access-control-allow-origin"),
                            r.headers.get("access-control-allow-credentials", "").strip().lower() == "true", r)
            if f and (best is None or _RANK[f.severity] > _RANK[best.severity]):
                best = f
        if best is not None:
            res.findings.append(best)
        if ctx.log:
            ctx.log(f"{target.base_url}: CORS checked on {len(seen)} URL(s), "
                    f"{'misconfig found' if best else 'no misconfig'}")
        return res

    def _judge(self, url, acao, acac, r):
        if not acao:
            return None
        reflected = acao == EVIL_ORIGIN
        if reflected and acac:
            sev, msg = "critical", "reflects an arbitrary Origin AND allows credentials: any website can read " \
                                   "this origin's authenticated responses."
        elif reflected:
            sev, msg = "high", "reflects an arbitrary Origin: any website can read responses (no credentials)."
        elif acao == "*" and acac:
            sev, msg = "medium", "Access-Control-Allow-Origin '*' together with credentials (invalid combo, " \
                                 "still a sign of an unsafe CORS policy)."
        elif acao == "*":
            sev, msg = "low", "Access-Control-Allow-Origin '*' - any origin may read responses; fine only for " \
                              "fully public, non-credentialed data."
        elif acao.lower() == "null":
            sev, msg = "medium", "reflects Origin 'null', which sandboxed iframes and some attackers can present."
        else:
            return None
        return FindingOut(
            title="CORS misconfiguration", severity=sev, url=url, status="verified",
            description=f"With Origin: {EVIL_ORIGIN}, the server answered "
                        f"Access-Control-Allow-Origin: {acao}"
                        f"{' and Access-Control-Allow-Credentials: true' if acac else ''}. It {msg}",
            remediation="Echo an Origin only after checking it against a strict allow-list; never reflect "
                        "arbitrary Origins or use '*'/'null' with credentials.",
            wstg=list(self.meta.wstg), cwe=[942, 346], owasp=["A05:2021-Security Misconfiguration"],
            evidence=[{"request": f"GET {url}\nOrigin: {EVIL_ORIGIN}",
                       "response": f"HTTP {r.status_code}\nAccess-Control-Allow-Origin: {acao}\n"
                                   f"Access-Control-Allow-Credentials: {acac}", "note": "CORS response headers"}],
            data={"acao": acao, "acac": acac})

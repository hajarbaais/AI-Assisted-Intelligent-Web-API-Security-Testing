"""WAF / CDN detection (Member A) - WSTG-INFO-10.

1. Passive: known headers and cookies of WAF/CDN vendors on the home page.
2. Active (one harmless request): the same URL with a query parameter that
   looks like an attack. If the answer changes to a block (403/406/...) or a
   block page, a WAF is in front. The payload never executes anything.
Knowing the WAF early lets the payload generator (Sprint 4) adapt.
"""
from __future__ import annotations

import re

import httpx

from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.scope.schema import INTENSITY_ORDER
from warden.plugins.recon._common import home, is_live

# (vendor, where, regex)  where = header name | "cookie" | "body"
SIGNATURES: list[tuple[str, str, str]] = [
    ("Cloudflare", "cf-ray", r"."),
    ("Cloudflare", "server", r"cloudflare"),
    ("Cloudflare", "cookie", r"^__cf_bm$|^cf_clearance$|^__cfduid$"),
    ("AWS CloudFront", "x-amz-cf-id", r"."),
    ("AWS WAF", "x-amzn-waf-action", r"."),
    ("AWS ELB", "cookie", r"^AWSALB(CORS)?$"),
    ("Akamai", "x-akamai-transformed", r"."),
    ("Akamai", "server", r"akamaighost"),
    ("Imperva Incapsula", "x-iinfo", r"."),
    ("Imperva Incapsula", "cookie", r"^incap_ses_|^visid_incap_"),
    ("Sucuri", "x-sucuri-id", r"."),
    ("Sucuri", "server", r"sucuri"),
    ("F5 BIG-IP", "cookie", r"^BIGipServer|^TS[0-9a-f]{6,}$"),
    ("F5 BIG-IP", "server", r"big-?ip"),
    ("Fastly", "x-fastly-request-id", r"."),
    ("Azure Front Door", "x-azure-ref", r"."),
    ("Barracuda", "cookie", r"^barra_counter_session$"),
    ("ModSecurity", "server", r"mod_security|modsecurity"),
    ("Wallarm", "server", r"wallarm"),
]
BLOCK_PAGE = re.compile(r"access denied|request (was )?blocked|web application firewall|"
                        r"attention required|incident id|not acceptable|mod_security|"
                        r"the requested url was rejected|security policy", re.I)
BLOCK_STATUS = {403, 406, 419, 429, 501, 999}
PROBE_PARAM = "warden_waf_probe"
PROBE_VALUE = "<script>alert('warden')</script>' OR '1'='1' UNION SELECT NULL-- ../../etc/passwd"


def passive(headers, cookie_names: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for vendor, where, rx in SIGNATURES:
        if where == "cookie":
            hits = [c for c in cookie_names if re.search(rx, c, re.I)]
            for c in hits:
                out.setdefault(vendor, []).append(f"cookie {c}")
        elif where in headers and re.search(rx, headers[where], re.I):
            out.setdefault(vendor, []).append(f"header {where}: {headers[where][:60]}")
    return out


@register
class WafDetect(Plugin):
    meta = PluginMeta(id="recon.waf", name="WAF / CDN detection", category="recon",
                      wstg=("WSTG-INFO-10",),
                      description="Detects a WAF or CDN (passive signatures + one harmless probe).")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return is_live(target, ctx)

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        base = home(target, ctx, self.meta.id)
        if base is None:
            return res
        vendors = passive(base.headers, list(base.cookies.keys()))

        blocked, probe_status = False, None
        # The active probe sends an attack-looking query string; in a real
        # environment that would trip WAF/IDS alarms, so it is INTRUSIVE and
        # only fires when the scope's intensity allows intrusive tests. The
        # passive signature detection above always runs.
        intrusive_ok = INTENSITY_ORDER[ctx.scope.get("intensity", "safe")] >= INTENSITY_ORDER["intrusive"]
        if not intrusive_ok:
            if ctx.log:
                ctx.log(f"{target.base_url}: WAF active probe skipped (scope intensity 'safe'; passive only)")
        else:
            try:
                p = ctx.http.get(target.base_url + "/", params={PROBE_PARAM: PROBE_VALUE},
                                 plugin=self.meta.id, follow=False)
                probe_status = p.status_code
                changed = p.status_code != base.status_code or (base.status_code < 400 and p.status_code >= 400)
                blocked = (changed and p.status_code in BLOCK_STATUS) or \
                          (bool(BLOCK_PAGE.search(p.text[:5000])) and not BLOCK_PAGE.search(base.text[:5000]))
                vendors_probe = passive(p.headers, list(p.cookies.keys()))
                for v, ev in vendors_probe.items():
                    vendors.setdefault(v, []).extend(e for e in ev if e not in vendors.get(v, []))
            except httpx.HTTPError as exc:
                # a dropped connection on an attack-looking request is itself a WAF sign
                blocked = True
                probe_status = f"connection error ({type(exc).__name__})"

        for v, ev in vendors.items():
            res.assets.append(AssetOut(kind="waf", value=v, data={
                "host": target.base_url, "evidence": ev, "blocks_attacks": blocked}))
        if blocked and not vendors:
            res.assets.append(AssetOut(kind="waf", value="Unknown WAF", data={
                "host": target.base_url, "evidence": [f"attack-like probe answered {probe_status} "
                                                      f"(baseline {base.status_code})"],
                "blocks_attacks": True}))
        if ctx.log:
            ctx.log(f"{target.base_url}: WAF {'detected: ' + ', '.join(vendors) if vendors else ('detected' if blocked else 'not detected')}")
        return res

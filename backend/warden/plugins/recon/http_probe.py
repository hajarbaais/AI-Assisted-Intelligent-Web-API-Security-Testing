"""Example plugin (Member B) used to test the pipeline end to end.

Member A owns the real recon plugins (live hosts, fingerprinting, WAF,
headers, TLS, exposed files, JS harvesting) and can replace this one.
"""
from __future__ import annotations

import re

import httpx

from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


@register
class HttpProbe(Plugin):
    meta = PluginMeta(id="recon.http_probe", name="HTTP probe (example)", category="recon",
                      wstg=("WSTG-INFO-04",), description="Checks the target answers and records title/server.")

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        try:
            r = ctx.http.get(target.base_url, plugin=self.meta.id)
        except httpx.HTTPError as exc:
            res.errors.append(f"{target.base_url} unreachable: {type(exc).__name__}")
            return res
        m = TITLE_RE.search(r.text[:20000])
        res.assets.append(AssetOut(kind="host", value=target.base_url, data={
            "status": r.status_code, "final_url": str(r.url), "server": r.headers.get("server"),
            "title": m.group(1).strip()[:120] if m else None}))
        return res

"""Live host check (Member A, replaces Member B's example; same id and asset shape).

Records every base URL that answers, with status, final URL after redirects,
server header and page title. Other recon plugins skip hosts that are down.
"""
from __future__ import annotations

import re

from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import home

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


@register
class HttpProbe(Plugin):
    meta = PluginMeta(id="recon.http_probe", name="Live hosts", category="recon",
                      wstg=("WSTG-INFO-04",),
                      description="Checks which in-scope base URLs answer; records status, title, server.")

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        r = home(target, ctx, self.meta.id)
        if r is None:
            res.errors.append(f"{target.base_url} unreachable")
            return res
        m = TITLE_RE.search(r.text[:20000])
        res.assets.append(AssetOut(kind="host", value=target.base_url, data={
            "status": r.status_code, "final_url": str(r.url), "server": r.headers.get("server"),
            "title": re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else None,
            "content_type": r.headers.get("content-type"), "length": len(r.content)}))
        if ctx.log:
            ctx.log(f"{target.base_url} is live (HTTP {r.status_code})")
        return res

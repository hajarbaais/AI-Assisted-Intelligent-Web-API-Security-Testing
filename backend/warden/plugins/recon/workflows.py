"""Workflow recorder plugin (Member A, Sprint 2) - records business flows as state machines.

Flow definitions are written by a human once per target, in lab/workflows/*.yaml (or the
folder named by WARDEN_WORKFLOWS_DIR). Two kinds:

    match: "localhost:3000"
    workflows:
      - name: add to basket then checkout
        account: alice                      # an account of the approved scope
        actions:                            # replayed in headless Chromium, logged in as alice
          - {goto: "/#/search"}
          - {click: "button[aria-label='Add to Basket']", note: "add the first product"}
          - {goto: "/#/basket"}
          - {click: "#checkoutButton"}
      - name: book creation (VAmPI)
        har: vampi-add-book.har             # recorded by the operator; NO request is sent

Every browser request goes through the ScopedClient (same interception as the crawler).
Intensity 'intrusive': a recorded flow really adds to the basket. In a 'safe' scope the
runner does not start this plugin at all.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from warden.auth.sessions import sessions_for
from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import is_live
from warden.workflows.recorder import build_workflow, exchanges_from_har

DEFAULT_DIR = Path(__file__).resolve().parents[4] / "lab" / "workflows"
ACTION_TIMEOUT_MS = 8000
SETTLE_AFTER_ACTION_MS = 1200


def load_definitions(base_url: str, folder: str | os.PathLike | None = None) -> list[dict]:
    """Workflow definitions for this target; each gets '_dir' (to resolve HAR paths)."""
    d = Path(folder or os.getenv("WARDEN_WORKFLOWS_DIR") or DEFAULT_DIR)
    netloc = urlsplit(base_url).netloc.lower()
    out = []
    for f in sorted(d.glob("*.y*ml")) if d.is_dir() else []:
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        if str(doc.get("match", "")).lower() not in (netloc, base_url.lower().rstrip("/")):
            continue
        for w in doc.get("workflows") or []:
            out.append({**w, "_dir": str(f.parent)})
    return out


@register
class WorkflowRecorder(Plugin):
    meta = PluginMeta(id="recon.workflows", name="Workflow recorder (state machine)", category="recon",
                      intensity="intrusive", wstg=("WSTG-BUSL-06", "WSTG-INFO-07"),
                      description="Replays human-written business flows (browser) or imports HAR files; "
                                  "builds steps, states and data flow between steps.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return is_live(target, ctx) and bool(load_definitions(target.base_url))

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        for d in load_definitions(target.base_url):
            name = d.get("name", "workflow")
            try:
                if d.get("har"):
                    wf = self._from_har(d, target, ctx, res)
                else:
                    wf = self._from_browser(d, target, ctx, res)
            except Exception as exc:                      # one broken flow must not stop the others
                res.errors.append(f"workflow '{name}': {type(exc).__name__}: {str(exc)[:200]}")
                continue
            if wf is None:
                continue
            res.assets.append(AssetOut(kind="workflow", value=f"{name} ({wf.get('account') or 'har'})", data=wf))
            if ctx.log:
                ctx.log(f"workflow '{name}': {len(wf['steps'])} steps, {wf['writes']} writes, "
                        f"{len(wf['states']) - 1} state changes, "
                        f"{sum(len(s['consumes']) for s in wf['steps'])} data-flow links")
        return res

    def _from_har(self, d: dict, target: Target, ctx: Context, res: PluginResult) -> dict:
        path = Path(d["_dir"]) / d["har"]
        exchanges, dropped = exchanges_from_har(json.loads(path.read_text(encoding="utf-8")), ctx.http.guard)
        if dropped:
            res.errors.append(f"workflow '{d.get('name')}': {len(dropped)} HAR entries out of scope ignored")
        return build_workflow(d.get("name", path.stem), exchanges, target.base_url, role=d.get("role"),
                              account=d.get("account"), source="recorded")

    def _from_browser(self, d: dict, target: Target, ctx: Context, res: PluginResult) -> dict | None:
        from playwright.sync_api import sync_playwright

        from warden.plugins.recon.crawler import NAV_TIMEOUT_MS, _Recorder, _settle, open_context

        mgr = sessions_for(target.base_url, ctx)
        active = getattr(mgr, "active", mgr.sessions[:1])
        s = next((x for x in active if x.account == d.get("account")), None)
        if s is None:
            res.errors.append(f"workflow '{d.get('name')}': account '{d.get('account')}' has no working session")
            return None
        safe = ctx.scope.get("intensity", "safe") == "safe"
        rec = _Recorder(s, self.meta.id, safe, keep_exchanges=True)
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
            try:
                bctx = open_context(browser, s, target.base_url, rec, purpose="workflow recorder")
                page = bctx.new_page()
                page.set_default_timeout(ACTION_TIMEOUT_MS)
                page.goto(target.base_url + "/", wait_until="load", timeout=NAV_TIMEOUT_MS)
                _settle(page)
                page.wait_for_timeout(1000)               # let pending home-page requests finish...
                rec.exchanges.clear()                     # ...then the flow starts (home page noise dropped)
                for n, a in enumerate(d.get("actions") or [], start=1):
                    rec.action = a.get("note") or f"{n}. " + ", ".join(f"{k}={v}" for k, v in a.items())
                    if "goto" in a:
                        url = a["goto"] if "://" in a["goto"] else target.base_url + "/" + a["goto"].lstrip("/")
                        if not ctx.http.guard.check(url).allowed:
                            raise ValueError(f"goto {url} is out of scope")
                        page.goto(url, wait_until="load", timeout=NAV_TIMEOUT_MS)
                    elif "click" in a:
                        page.click(a["click"])
                    elif "fill" in a:
                        page.fill(a["fill"], str(a.get("value", "")))
                    elif "press" in a:
                        page.keyboard.press(a["press"])
                    elif "wait" in a:
                        page.wait_for_timeout(int(a["wait"]))
                        continue
                    _settle(page, 4000)
                    # Playwright handles route events only while we wait: without this pause, the requests
                    # of this action are processed during the NEXT one and get the wrong note
                    page.wait_for_timeout(SETTLE_AFTER_ACTION_MS)
            finally:
                browser.close()
        if rec.blocked:
            res.errors.append(f"workflow '{d.get('name')}': {len(rec.blocked)} requests blocked by scope")
        return build_workflow(d.get("name", "workflow"), rec.exchanges, target.base_url, role=s.role,
                              account=s.account, source="recorded")

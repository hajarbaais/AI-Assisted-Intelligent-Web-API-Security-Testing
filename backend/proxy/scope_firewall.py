"""mitmproxy addon: scope firewall (layer 2 of scope enforcement).

Run:   mitmdump -s proxy/scope_firewall.py --set warden_scope=/data/active_scope.json
Every request is checked with the SAME ScopeGuard as the worker. Out-of-scope
requests never reach the network: the proxy answers 403 itself and logs it.
The scope file is written by the backend when a scan starts and is reloaded
automatically when it changes. No scope file = everything is blocked.
"""
from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # make "warden" importable

from warden.scope.guard import Decision, ScopeGuard  # noqa: E402  (stdlib-only module)

log = logging.getLogger("warden.firewall")


class ScopeFirewall:
    def __init__(self, scope_file: str | None = None, audit_file: str | None = None):
        self.scope_file = Path(scope_file or os.getenv("WARDEN_SCOPE_FILE", "/data/active_scope.json"))
        self.audit_file = Path(audit_file or os.getenv("WARDEN_FIREWALL_AUDIT", "/data/firewall_audit.jsonl"))
        self._mtime: float | None = None
        self._guard: ScopeGuard | None = None

    # mitmproxy option, optional
    def load(self, loader):
        loader.add_option("warden_scope", str, str(self.scope_file), "Path of the approved scope JSON")

    def configure(self, updated):
        try:
            from mitmproxy import ctx
            if "warden_scope" in updated:
                self.scope_file = Path(ctx.options.warden_scope)
                self._mtime = None
        except ImportError:
            pass

    def _current_guard(self) -> ScopeGuard | None:
        try:
            mtime = self.scope_file.stat().st_mtime
        except FileNotFoundError:
            self._guard, self._mtime = None, None
            return None
        if mtime != self._mtime:
            try:
                self._guard = ScopeGuard(json.loads(self.scope_file.read_text(encoding="utf-8")))
                self._mtime = mtime
                log.info("scope reloaded from %s", self.scope_file)
            except (OSError, ValueError) as exc:
                log.error("invalid scope file, blocking everything: %s", exc)
                self._guard = None
        return self._guard

    def decide(self, url: str, method: str) -> Decision:
        guard = self._current_guard()
        if guard is None:
            return Decision(False, "no active scope loaded")
        return guard.check(url, method)

    def _audit(self, method: str, url: str, d: Decision) -> None:
        try:
            self.audit_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.audit_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "method": method,
                                     "url": url, "allowed": d.allowed, "reason": d.reason}) + "\n")
        except OSError:
            pass

    # mitmproxy hook
    def request(self, flow) -> None:
        url, method = flow.request.pretty_url, flow.request.method
        d = self.decide(url, method)
        self._audit(method, url, d)
        if not d.allowed:
            log.warning("BLOCKED %s %s: %s", method, url, d.reason)
            from mitmproxy import http
            flow.response = http.Response.make(
                403, json.dumps({"blocked_by": "WARDEN scope firewall", "reason": d.reason}),
                {"Content-Type": "application/json", "X-Warden-Firewall": "blocked"})


addons = [ScopeFirewall()]

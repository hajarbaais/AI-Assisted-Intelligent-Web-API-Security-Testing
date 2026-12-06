"""The only HTTP client plugins may use.

Layer 1 of scope enforcement: every request, and every redirect hop, is
checked by ScopeGuard before it leaves, rate-limited, and audited.
Layer 2 (optional, WARDEN_PROXY_URL): traffic also goes through the
mitmproxy firewall, which applies the same guard independently.
"""
from __future__ import annotations

import threading
import time
from typing import Callable
from urllib.parse import urljoin

import httpx

from warden.scope.guard import ScopeGuard

USER_AGENT = "WARDEN/0.1 (authorized security test)"

AuditSink = Callable[[str, str, str, bool, str], None]   # plugin, method, url, allowed, reason


class OutOfScopeError(Exception):
    pass


class RateLimiter:
    def __init__(self, rps: float):
        self.interval = 1.0 / rps if rps > 0 else 0.0
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            if self._next > now:
                time.sleep(self._next - now)
                now = self._next
            self._next = now + self.interval


class ScopedClient:
    def __init__(self, guard: ScopeGuard, audit: AuditSink | None = None, timeout: float = 10.0,
                 proxy: str | None = None, transport: httpx.BaseTransport | None = None):
        self.guard = guard
        self.audit = audit or (lambda *a: None)
        self.limiter = RateLimiter(float(guard.scope.get("rate_limit_rps") or 5))
        self.stopped = threading.Event()     # kill switch
        self._client = httpx.Client(timeout=timeout, verify=False, follow_redirects=False,
                                    headers={"User-Agent": USER_AGENT}, proxy=proxy, transport=transport)

    def close(self) -> None:
        self._client.close()

    def request(self, method: str, url: str, *, plugin: str = "?", follow: bool = True,
                max_redirects: int = 5, max_bytes: int = 5_000_000, **kwargs) -> httpx.Response:
        hops = 0
        while True:
            if self.stopped.is_set():
                raise OutOfScopeError("scan stopped by operator")
            d = self.guard.check(url, method)
            self.audit(plugin, method, url, d.allowed, d.reason)
            if not d.allowed:
                raise OutOfScopeError(f"{method} {url} blocked: {d.reason}")
            self.limiter.wait()
            with self._client.stream(method, url, **kwargs) as resp:
                buf, size = [], 0
                for chunk in resp.iter_bytes():
                    buf.append(chunk)
                    size += len(chunk)
                    if size >= max_bytes:
                        break
                resp._content = b"".join(buf)[:max_bytes]
            if follow and resp.is_redirect and hops < max_redirects:
                hops += 1
                url = urljoin(str(resp.url), resp.headers["location"])
                if method not in ("GET", "HEAD"):
                    method = "GET"
                    kwargs = {k: v for k, v in kwargs.items() if k not in ("content", "data", "json", "files")}
                continue
            return resp

    def get(self, url: str, **kw) -> httpx.Response:
        return self.request("GET", url, **kw)

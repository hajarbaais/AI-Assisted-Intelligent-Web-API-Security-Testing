"""The only HTTP client plugins may use.

Layer 1 of scope enforcement: every request, and every redirect hop, is
checked by ScopeGuard before it leaves, rate-limited, and audited.
Layer 2 (optional, WARDEN_PROXY_URL): traffic also goes through the
mitmproxy firewall, which applies the same guard independently.
"""
from __future__ import annotations

import os
import socket
import ssl
import tempfile
import threading
import time
import warnings
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from warden.scope.guard import DEFAULT_PORTS, ScopeGuard, norm_host

USER_AGENT = "WARDEN/0.1 (authorized security test)"

AuditSink = Callable[[str, str, str, bool, str], None]   # plugin, method, url, allowed, reason


def same_target(url: str) -> bool:
    """Defense in depth against parser differentials: the guard reads the URL with
    urllib, httpx sends it with its own parser. Both must agree on host and port,
    otherwise the guard may have approved a different host than the one contacted."""
    try:
        a = urlsplit(url)
        b = httpx.URL(url)
        a_port = a.port or DEFAULT_PORTS.get((a.scheme or "").lower())
        b_port = b.port or DEFAULT_PORTS.get(b.scheme)
    except (ValueError, httpx.InvalidURL):
        return False
    if not a.hostname or not b.host:
        return False
    return norm_host(a.hostname) == norm_host(b.host) and a_port == b_port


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
                max_redirects: int = 5, max_bytes: int = 5_000_000, jar: httpx.Cookies | None = None,
                **kwargs) -> httpx.Response:
        """`jar`: the cookie jar of one session (multi-role testing). Cookies are NEVER shared
        between sessions or plugins: without a jar, a temporary one lives for this call only
        (so login -> redirect -> page still works)."""
        jar = jar if jar is not None else httpx.Cookies()
        hops = 0
        while True:
            if self.stopped.is_set():
                raise OutOfScopeError("scan stopped by operator")
            d = self.guard.check(url, method)
            if d.allowed and not same_target(url):
                d = type(d)(False, "URL is parsed differently by the HTTP library - refused")
            self.audit(plugin, method, url, d.allowed, d.reason)
            if not d.allowed:
                raise OutOfScopeError(f"{method} {url} blocked: {d.reason}")
            self.limiter.wait()
            req = self._client.build_request(method, url, **kwargs)
            jar.set_cookie_header(req)
            resp = self._client.send(req, stream=True)
            try:
                buf, size = [], 0
                for chunk in resp.iter_bytes():
                    buf.append(chunk)
                    size += len(chunk)
                    if size >= max_bytes:
                        break
                resp._content = b"".join(buf)[:max_bytes]
            finally:
                resp.close()
                jar.extract_cookies(resp)
                self._client.cookies.clear()         # the shared client never keeps cookies
            if follow and resp.is_redirect and resp.headers.get("location") and hops < max_redirects:
                hops += 1
                url = urljoin(str(resp.url), resp.headers["location"])
                if method not in ("GET", "HEAD"):
                    method = "GET"
                    kwargs = {k: v for k, v in kwargs.items() if k not in ("content", "data", "json", "files")}
                continue
            return resp

    def get(self, url: str, **kw) -> httpx.Response:
        return self.request("GET", url, **kw)

    # ------------------------------------------------------------------ TLS
    def tls_probe(self, url: str, *, plugin: str = "?", version: "ssl.TLSVersion | None" = None,
                  verify: bool = False, timeout: float = 5.0) -> dict:
        """One TLS handshake with the host of `url` (no HTTP request sent).

        Same rules as request(): scope guard, audit, rate limit, kill switch.
        Note: this is a direct connection - layer 2 (mitmproxy) cannot inspect
        TLS handshakes without replacing the certificate, so only layer 1 applies.
        Returns {"version", "cipher", "cert"} or raises ssl.SSLError / OSError.
        """
        if self.stopped.is_set():
            raise OutOfScopeError("scan stopped by operator")
        d = self.guard.check(url, "TLS")
        if d.allowed and not same_target(url):
            d = type(d)(False, "URL is parsed differently by the HTTP library - refused")
        self.audit(plugin, "TLS", url, d.allowed, d.reason)
        if not d.allowed:
            raise OutOfScopeError(f"TLS {url} blocked: {d.reason}")
        self.limiter.wait()
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port or 443
        if verify:
            ctx = ssl.create_default_context()
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")       # allow old ciphers so we can SEE them
            except ssl.SSLError:
                pass
        if version is not None:
            with warnings.catch_warnings():       # old versions are used on purpose, to detect them
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = version
                ctx.maximum_version = version
        sni = None if _is_ip(host) else host
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                der = tls.getpeercert(binary_form=True)
                return {"version": tls.version(), "cipher": tls.cipher(), "cert": decode_cert(der)}


def _is_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def decode_cert(der: bytes | None) -> dict:
    """Readable fields of a DER certificate using only the standard library."""
    if not der:
        return {}
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem)
        raw = ssl._ssl._test_decode_cert(path)        # CPython helper, stable since 2.7
    except Exception:
        return {}
    finally:
        os.unlink(path)

    def flat(rdns):
        return {k: v for rdn in rdns or () for k, v in rdn}

    return {"subject": flat(raw.get("subject")), "issuer": flat(raw.get("issuer")),
            "not_before": raw.get("notBefore"), "not_after": raw.get("notAfter"),
            "san": [v for _, v in raw.get("subjectAltName", ())], "serial": raw.get("serialNumber")}

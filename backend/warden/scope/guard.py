"""Scope guard: the deterministic answer to 'may WARDEN send this request?'.

Default deny, no AI. Standard library only, so the exact same code runs
in the worker (ScopedClient) and inside the mitmproxy firewall addon.
Takes the approved scope as a plain dict (Scope.model_dump(mode="json")).
"""
from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def norm_host(host: str) -> str:
    host = host.strip().lower().rstrip(".").strip("[]")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def split_pattern(pattern: str) -> tuple[str, int | None]:
    """'localhost:3000' -> ('localhost', 3000); 'https://a.lab' -> ('a.lab', None);
    '[fd00::5]:8080' -> ('fd00::5', 8080)."""
    pattern = pattern.strip()
    if "://" in pattern:
        p = urlsplit(pattern)
        return norm_host(p.hostname or ""), p.port
    if pattern.startswith("["):                      # IPv6: "[fd00::5]" or "[fd00::5]:8080"
        host, _, rest = pattern[1:].partition("]")
        if rest.startswith(":") and rest[1:].isdigit():
            return norm_host(host), int(rest[1:])
        return norm_host(host), None
    if pattern.count(":") == 1:
        host, port = pattern.split(":")
        if port.isdigit():
            return norm_host(host), int(port)
    return norm_host(pattern), None


def host_matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host != pattern[2:]
    return host == pattern


def _ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _dt(v) -> datetime | None:
    if v is None or isinstance(v, datetime):
        dt = v
    else:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    if dt is not None and dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def decode_path(path: str, rounds: int = 5) -> str:
    """Decode a URL path until it stops changing, so %252f (double) or %25252f (triple)
    encoding cannot hide an excluded path. Also turns \\ into /."""
    for _ in range(rounds):
        nxt = unquote(path)
        if nxt == path:
            break
        path = nxt
    return path.replace("\\", "/")


class ScopeGuard:
    def __init__(self, scope: dict, clock=None):
        self.scope = scope
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        ins = scope.get("in_scope") or {}
        self._domains = [split_pattern(d) for d in ins.get("domains", [])]
        self._nets = []
        for e in ins.get("ips", []):
            h, port = split_pattern(e)
            try:
                self._nets.append((ipaddress.ip_network(h, strict=False), port))
            except ValueError:
                continue  # invalid entries never widen the scope
        self._excluded = [p if p.startswith("/") else "/" + p for p in ins.get("paths_excluded", [])]
        self._oos = [split_pattern(o) for o in scope.get("out_of_scope", [])]
        self._from = _dt(scope.get("valid_from"))
        self._until = _dt(scope.get("valid_until"))

    def _out_of_scope(self, host: str, port: int) -> bool:
        ip = _ip(host)
        for pat, pport in self._oos:
            if pport is not None and pport != port:
                continue
            if ip is not None:
                try:
                    if ip in ipaddress.ip_network(pat, strict=False):
                        return True
                except ValueError:
                    pass
            elif host_matches(host, pat) or host_matches(host, "*." + pat):
                return True  # an out-of-scope domain also excludes its subdomains
        return False

    def check(self, url: str, method: str = "GET") -> Decision:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return Decision(False, "malformed URL")
        scheme = (parts.scheme or "").lower()
        if scheme not in DEFAULT_PORTS:
            return Decision(False, f"scheme '{scheme}' not allowed")
        if not parts.hostname:
            return Decision(False, "URL has no host")
        if parts.username or parts.password:
            return Decision(False, "URLs with embedded credentials are refused")
        host = norm_host(parts.hostname)
        port = port or DEFAULT_PORTS[scheme]

        now = self._clock()
        if self._from is None or self._until is None:
            return Decision(False, "scope has no validity window")
        if now < self._from:
            return Decision(False, "engagement has not started yet")
        if now > self._until:
            return Decision(False, "engagement window has ended")

        if self._out_of_scope(host, port):
            return Decision(False, f"{host} is explicitly out of scope")

        ip = _ip(host)
        if ip is not None:
            ok = any(ip in net and (p is None or p == port) for net, p in self._nets)
        else:
            ok = any(host_matches(host, pat) and (p is None or p == port) for pat, p in self._domains)
        if not ok:
            return Decision(False, f"{host}:{port} is not in scope")

        segs: list[str] = []
        for seg in decode_path(parts.path or "/").split("/"):
            # drop path parameters (/admin;x=1 -> /admin) and anything after a null byte
            seg = seg.split(";", 1)[0].split("\x00", 1)[0]
            if seg == "..":
                if segs:
                    segs.pop()
            elif seg not in ("", "."):
                segs.append(seg)
        clean = "/" + "/".join(segs)
        low = clean.lower()
        for ex in self._excluded:
            exl = ex.rstrip("/").lower() or "/"
            if low == exl or low.startswith(exl + "/") or fnmatch.fnmatch(low, ex.lower()):
                return Decision(False, f"path {clean} is excluded by scope")
        return Decision(True, "in scope")

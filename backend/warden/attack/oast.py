"""Out-of-band application security testing (OAST) collector (Member A, Sprint 3).

For *blind* bugs the target never answers us directly (blind SSRF, blind command
injection, XXE, some SQLi). Instead we make the TARGET call a server we control and
embed a unique token. If our collector receives that token, the bug is real.

This is a small self-hosted interactsh: a local HTTP collector. For a real engagement
Member B/infra runs an interactsh server reachable by DNS and HTTP; the same interface
(`token()` -> url, `hits(token)`) would wrap it. Here the collector listens on an
in-scope host:port of the lab network so the lab containers can reach it.

The collector is passive: it only records who called it. It never attacks anything.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass
class Hit:
    token: str
    method: str
    path: str
    source_ip: str
    user_agent: str
    at: float = field(default_factory=time.time)


class LocalOASTCollector:
    """Start/stop a local HTTP catcher. token() mints a unique callback URL; hits() reads callbacks."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, public_host: str | None = None):
        self._hits: list[Hit] = []
        self._lock = threading.Lock()
        collector = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self):
                token = self.path.strip("/").split("/")[0].split("?")[0]
                with collector._lock:
                    collector._hits.append(Hit(token, self.command, self.path,
                                               self.client_address[0], self.headers.get("User-Agent", "")))
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"warden-oast")

            do_GET = do_POST = do_PUT = do_HEAD = _record

            def log_message(self, *a):          # keep the test output clean
                pass

        self._server = ThreadingHTTPServer((host, port), Handler)
        self.host = host
        self.port = self._server.server_address[1]
        self.public_host = public_host or host
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    @property
    def base_url(self) -> str:
        return f"http://{self.public_host}:{self.port}"

    def token(self) -> tuple[str, str]:
        """Return (token, callback_url). Put the URL in a payload; later check hits(token)."""
        t = "w" + secrets.token_hex(8)
        return t, f"{self.base_url}/{t}"

    def hits(self, token: str, *, wait: float = 0.0, poll: float = 0.2) -> list[Hit]:
        """Callbacks seen for this token; optionally wait up to `wait` seconds for the first one."""
        deadline = time.monotonic() + wait
        while True:
            with self._lock:
                found = [h for h in self._hits if h.token == token]
            if found or time.monotonic() >= deadline:
                return found
            time.sleep(poll)

    def received(self, token: str, **kw) -> bool:
        return bool(self.hits(token, **kw))

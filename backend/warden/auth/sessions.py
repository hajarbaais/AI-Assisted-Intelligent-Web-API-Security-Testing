"""Multi-role session manager (Member A, Sprint 2, epic E5).

One Session per test account of the APPROVED scope (`accounts: [{role, id}]`),
plus an anonymous session. Every request still goes through the ScopedClient
(scope guard, audit, rate limit, kill switch); each session has its OWN cookie
jar and auth headers, so alice, bob and admin1 never share state.

Login recipes (one per target, see lab/credentials.example.yaml):
- form            : HTML form login, cookie session, CSRF hidden field fetched first
- json            : JSON login, token read from the response (JSON path) -> header
- bearer / api_key: a static token / key (header or query parameter)
- basic           : HTTP basic auth
- oauth2_password, oauth2_client_credentials : token endpoint (lab OAuth2)

Keeping sessions alive: a JWT is renewed before its `exp`, and a 401 (or a
configured "logged out" answer) triggers one re-login and one retry. A CSRF
token cookie (XSRF-TOKEN, csrftoken) is mirrored into its header automatically.

Credentials never come from the scope document. Dev/lab: a YAML file named by
WARDEN_CREDENTIALS_FILE (default lab/credentials.local.yaml, git-ignored).
Production: Member B's secrets store will provide the same structure through
load_credentials() - the only function to swap.
"""
from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import httpx
import yaml

from warden.core.http import OutOfScopeError, ScopedClient

DEFAULT_CRED_FILE = Path(__file__).resolve().parents[3] / "lab" / "credentials.local.yaml"
CSRF_FIELD = re.compile(r"<input[^>]+name=[\"']([^\"']*(?:csrf|xsrf|_token|authenticity_token|"
                        r"__RequestVerificationToken)[^\"']*)[\"'][^>]*>", re.I)
VALUE_ATTR = re.compile(r"value=[\"']([^\"']*)[\"']", re.I)
CSRF_COOKIES = {"xsrf-token": "X-XSRF-TOKEN", "csrftoken": "X-CSRFToken", "csrf_token": "X-CSRF-Token"}
RENEW_BEFORE_S = 60


class LoginError(Exception):
    pass


# ------------------------------------------------------------------ credentials

def load_credentials(path: str | os.PathLike | None = None) -> dict:
    """{label: {match, recipe, check?, accounts: {account_id: {username, password, token...}}}}"""
    p = Path(path or os.getenv("WARDEN_CREDENTIALS_FILE") or DEFAULT_CRED_FILE)
    if not p.exists():
        return {}
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return data if isinstance(data, dict) else {}


def target_config(creds: dict, base_url: str) -> dict | None:
    netloc = urlsplit(base_url).netloc.lower()
    for cfg in creds.values():
        if isinstance(cfg, dict) and str(cfg.get("match", "")).lower() in (netloc, base_url.lower()):
            return cfg
    return None


def json_path(doc: Any, path: str) -> Any:
    """'authentication.token' or 'data.0.token' -> value, None if missing."""
    cur = doc
    for part in path.split("."):
        if isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def jwt_exp(token: str) -> float | None:
    """`exp` claim of a JWT (no signature check: we only want to know when to renew)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        exp = json.loads(base64.urlsafe_b64decode(payload)).get("exp")
        return float(exp) if exp else None
    except (IndexError, ValueError, AttributeError):
        return None


def cookie_domain(base_url: str) -> str:
    """Domain for a cookie we set ourselves: only this host. Python's cookie jar sees a dotless host
    ('localhost') as 'localhost.local'. Never '' (that would send the token to every host)."""
    host = (urlsplit(base_url).hostname or "").lower()
    return host if "." in host or ":" in host else host + ".local"


def _fill(template: Any, secrets: dict) -> Any:
    """Replace '{username}' / '{password}' placeholders in a recipe body."""
    if isinstance(template, str):
        return re.sub(r"\{(\w+)\}", lambda m: str(secrets.get(m.group(1), m.group(0))), template)
    if isinstance(template, dict):
        return {k: _fill(v, secrets) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, secrets) for v in template]
    return template


# ------------------------------------------------------------------ session

@dataclass
class Session:
    role: str
    account: str | None
    base_url: str
    http: ScopedClient
    recipe: dict = field(default_factory=dict)
    secrets: dict = field(default_factory=dict, repr=False)      # never logged, never in repr
    check: dict | None = None
    clock: Callable[[], float] = time.time
    jar: httpx.Cookies = field(default_factory=httpx.Cookies)
    headers: dict = field(default_factory=dict, repr=False)
    params: dict = field(default_factory=dict, repr=False)
    storage: dict = field(default_factory=dict, repr=False)      # login values a SPA keeps in sessionStorage
    expires_at: float | None = None
    logged_in: bool = False
    logins: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def anonymous(self) -> bool:
        return self.account is None

    def _url(self, u: str) -> str:
        return u if "://" in u else urljoin(self.base_url + "/", u.lstrip("/"))

    # ---------------- login
    def login(self) -> None:
        if self.anonymous:
            return
        r = self.recipe
        kind = r.get("type")
        self.jar.clear()
        self.headers, self.params, self.storage, self.expires_at = {}, {}, {}, None
        pid = "auth.session"
        if kind == "form":
            page = self.http.get(self._url(r.get("page", r["url"])), plugin=pid, jar=self.jar)
            body = _fill(r.get("fields", {"username": "{username}", "password": "{password}"}), self.secrets)
            for m in CSRF_FIELD.finditer(page.text):
                v = VALUE_ATTR.search(m.group(0))
                if v:
                    body.setdefault(m.group(1), v.group(1))
            resp = self.http.request("POST", self._url(r["url"]), plugin=pid, data=body, jar=self.jar,
                                     headers=self._csrf_headers())
            if resp.status_code >= 400 or (r.get("fail_contains") and r["fail_contains"] in resp.text):
                raise LoginError(f"form login failed for {self.account}: HTTP {resp.status_code}")
        elif kind in ("json", "oauth2_password", "oauth2_client_credentials"):
            if kind == "json":
                body = _fill(r.get("body", {"username": "{username}", "password": "{password}"}), self.secrets)
                resp = self.http.request("POST", self._url(r["url"]), plugin=pid, json=body, jar=self.jar,
                                         headers=self._csrf_headers())
            else:
                grant = "password" if kind == "oauth2_password" else "client_credentials"
                form = {"grant_type": grant, "client_id": self.secrets.get("client_id", r.get("client_id", ""))}
                if grant == "password":
                    form |= {"username": self.secrets.get("username", ""), "password": self.secrets.get("password", "")}
                if self.secrets.get("client_secret"):
                    form["client_secret"] = self.secrets["client_secret"]
                if r.get("scope"):
                    form["scope"] = r["scope"]
                resp = self.http.request("POST", self._url(r["url"]), plugin=pid, data=form, jar=self.jar)
            if resp.status_code >= 400:
                raise LoginError(f"{kind} login failed for {self.account}: HTTP {resp.status_code}")
            try:
                payload = resp.json()
            except ValueError:
                raise LoginError(f"{kind} login for {self.account}: answer is not JSON") from None
            for key, path in (r.get("session_storage") or {}).items():    # e.g. {bid: authentication.bid}
                value = json_path(payload, path)
                if value is not None:
                    self.storage[key] = str(value)
            token = json_path(payload, r.get("token", "access_token"))
            if not token and r.get("token_cookie"):
                token = self.jar.get(r["token_cookie"])
            if not token and not self.jar:
                raise LoginError(f"{kind} login for {self.account}: no token at '{r.get('token', 'access_token')}'")
            if token:
                self.headers[r.get("header", "Authorization")] = r.get("prefix", "Bearer ") + str(token)
                if r.get("cookie"):                  # SPA that ALSO reads the token from a cookie (Juice Shop)
                    self.jar.set(r["cookie"], str(token), domain=cookie_domain(self.base_url))
                exp = jwt_exp(str(token))
                ttl = json_path(payload, "expires_in")
                self.expires_at = exp or (self.clock() + float(ttl) if isinstance(ttl, (int, float)) else None)
        elif kind == "bearer":
            self.headers[r.get("header", "Authorization")] = r.get("prefix", "Bearer ") + self.secrets["token"]
            self.expires_at = jwt_exp(self.secrets["token"])
        elif kind == "api_key":
            if r.get("in", "header") == "query":
                self.params[r["name"]] = self.secrets["key"]
            else:
                self.headers[r.get("name", "X-API-Key")] = self.secrets["key"]
        elif kind == "basic":
            raw = f"{self.secrets['username']}:{self.secrets['password']}".encode()
            self.headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        else:
            raise LoginError(f"unknown login recipe type '{kind}'")
        self.logins += 1
        self.logged_in = True
        if self.check and not self.is_valid():
            self.logged_in = False
            raise LoginError(f"login check failed for {self.account}")

    def is_valid(self) -> bool:
        """The configured check (e.g. GET /rest/user/whoami contains 'email')."""
        if not self.check:
            return self.logged_in
        resp = self._send("GET", self._url(self.check["url"]), plugin="auth.session")
        ok = (resp.status_code == self.check["expect_status"]) if "expect_status" in self.check             else resp.status_code < 400
        if self.check.get("expect_contains"):
            ok = ok and self.check["expect_contains"] in resp.text
        return ok

    # ---------------- requests
    def _csrf_headers(self) -> dict:
        h = {}
        for name, value in self.jar.items():
            if name.lower() in CSRF_COOKIES:
                h[CSRF_COOKIES[name.lower()]] = value
        return h

    def _send(self, method: str, url: str, plugin: str, **kw) -> httpx.Response:
        headers = {**self.headers, **self._csrf_headers(), **kw.pop("headers", {})}
        params = {**self.params, **(kw.pop("params", None) or {})} or None
        return self.http.request(method, url, plugin=plugin, jar=self.jar, headers=headers, params=params, **kw)

    def _needs_renewal(self) -> bool:
        return self.expires_at is not None and self.clock() >= self.expires_at - RENEW_BEFORE_S

    def request(self, method: str, url: str, *, plugin: str = "?", **kw) -> httpx.Response:
        """Authenticated request; renews the session before expiry and retries once after a 401."""
        if not self.anonymous:
            with self._lock:
                if not self.logged_in or self._needs_renewal():
                    self.login()
        resp = self._send(method, url, plugin, **dict(kw))
        logged_out = resp.status_code == 401 or (
            self.recipe.get("logged_out_contains") and self.recipe["logged_out_contains"] in resp.text[:5000])
        if not self.anonymous and logged_out:
            with self._lock:
                self.login()
            resp = self._send(method, url, plugin, **dict(kw))
        return resp

    def get(self, url: str, **kw) -> httpx.Response:
        return self.request("GET", url, **kw)


# ------------------------------------------------------------------ manager

class SessionManager:
    """Builds the sessions of one target from the approved scope + the credentials."""

    def __init__(self, scope: dict, http: ScopedClient, base_url: str, creds: dict | None = None,
                 clock: Callable[[], float] = time.time):
        self.base_url = base_url.rstrip("/")
        self.errors: list[str] = []
        cfg = target_config(creds if creds is not None else load_credentials(), self.base_url) or {}
        self.sessions: list[Session] = [Session("anonymous", None, self.base_url, http, clock=clock)]
        accounts = cfg.get("accounts") or {}
        for acc in scope.get("accounts") or []:
            secrets = accounts.get(acc.get("id"))
            if not cfg or not secrets:
                self.errors.append(f"no credentials for account '{acc.get('id')}' on {self.base_url}")
                continue
            self.sessions.append(Session(acc.get("role", "user"), acc.get("id"), self.base_url, http,
                                         recipe=cfg.get("recipe") or {}, secrets=dict(secrets),
                                         check=cfg.get("check"), clock=clock))

    def login_all(self) -> list[Session]:
        """Logs every account in; returns the sessions that work (errors kept in self.errors)."""
        ok = []
        for s in self.sessions:
            try:
                s.login()
                ok.append(s)
            except (LoginError, OutOfScopeError, httpx.HTTPError, KeyError) as exc:   # one bad recipe != stop
                self.errors.append(f"{s.account}: {exc}")
        return ok


def sessions_for(target_base_url: str, ctx) -> SessionManager:
    """Shared per scan and per target (cached on the Context, like the home page)."""
    cache: dict = ctx.__dict__.setdefault("_sessions", {})
    if target_base_url not in cache:
        mgr = SessionManager(ctx.scope, ctx.http, target_base_url)
        mgr.active = mgr.login_all()
        cache[target_base_url] = mgr
    return cache[target_base_url]

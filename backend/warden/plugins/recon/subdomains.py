"""Subdomain discovery with subfinder (Member A) - WSTG-INFO-04.

Runs ONCE per scan, only for wildcard scope entries ('*.example.com' ->
enumerate example.com). subfinder is passive: it asks public sources
(certificate logs, DNS datasets), it sends nothing to the target.
Every subdomain found is checked by the scope guard:
- in scope and resolving in DNS -> added as a new scan target for the next plugins;
- out of scope -> recorded as an asset, never contacted.
Lab names (.lab, .local, .test, localhost, IPs) are skipped: no public data exists.
"""
from __future__ import annotations

import shutil
import socket
import subprocess

from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.scope.guard import split_pattern

PRIVATE_TLDS = (".lab", ".local", ".test", ".internal", ".localhost", ".lan", ".home", ".corp", ".example",
                ".invalid")
TIMEOUT_S = 180
MAX_NEW_TARGETS = 50


def base_domains(scope: dict) -> list[str]:
    out = []
    for d in (scope.get("in_scope") or {}).get("domains", []):
        host, _ = split_pattern(d)
        if host.startswith("*.") and not host.endswith(PRIVATE_TLDS) and "." in host[2:]:
            out.append(host[2:])
    return sorted(set(out))


def run_subfinder(domain: str) -> list[str]:
    """Separate function so tests can replace it."""
    exe = shutil.which("subfinder")
    if not exe:
        raise FileNotFoundError("subfinder is not installed (apt install subfinder)")
    p = subprocess.run([exe, "-d", domain, "-silent", "-timeout", "20", "-max-time", "3"],
                       capture_output=True, text=True, timeout=TIMEOUT_S)
    return [line.strip().lower() for line in p.stdout.splitlines() if line.strip()]


def resolves(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None)
        return True
    except OSError:
        return False


@register
class Subdomains(Plugin):
    meta = PluginMeta(id="recon.subdomains", name="Subdomain discovery (subfinder)", category="recon",
                      wstg=("WSTG-INFO-04",),
                      description="Passive subdomain enumeration for wildcard scope entries.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        done = ctx.__dict__.setdefault("_subdomains_done", False)
        return not done and bool(base_domains(ctx.scope))

    def run(self, target: Target, ctx: Context) -> PluginResult:
        ctx._subdomains_done = True
        res = PluginResult()
        known = {t.base_url for t in ctx.targets}
        added = 0
        for dom in base_domains(ctx.scope):
            try:
                subs = run_subfinder(dom)
            except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
                res.errors.append(f"subfinder on {dom}: {exc}")
                continue
            for sub in sorted(set(subs)):
                url = f"https://{sub}/"
                in_scope = ctx.http.guard.check(url).allowed
                live = in_scope and resolves(sub)
                res.assets.append(AssetOut(kind="subdomain", value=sub, data={
                    "parent": dom, "in_scope": in_scope, "resolves": live, "source": "subfinder"}))
                if live and added < MAX_NEW_TARGETS:
                    for scheme in ("https", "http"):
                        b = f"{scheme}://{sub}"
                        if b not in known:
                            ctx.targets.append(Target(b))
                            known.add(b)
                    added += 1
            if ctx.log:
                ctx.log(f"subfinder {dom}: {len(subs)} found, {added} new in-scope targets")
        return res

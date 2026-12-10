"""Exposed sensitive files and metafiles (Member A).

WSTG-CONF-04 (backup / unreferenced files), WSTG-INFO-03 (metafiles),
WSTG-CONF-05 (admin interfaces), WSTG-CONF-09 (file permissions).

False positives are the main risk here: many SPAs (Juice Shop included)
answer 200 with the same page for ANY path ("soft 404"). So:
1. a random path is requested first to learn what "not found" looks like;
2. a candidate is reported only if its CONTENT matches what the real file
   looks like (e.g. .git/HEAD starts with 'ref: refs/') and it is not the
   soft-404 page.
Secrets found in files are redacted in the evidence.
"""
from __future__ import annotations

import re
import secrets as _rnd
from dataclasses import dataclass
from urllib.parse import urljoin

import httpx

from warden.core.http import OutOfScopeError
from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import evidence, finding, is_live

MAX_BYTES = 256_000


@dataclass(frozen=True)
class Check:
    path: str
    title: str
    severity: str
    validator: str            # regex on the body (bytes decoded as latin-1), or "" = special
    wstg: str = "WSTG-CONF-04"
    cwe: int = 538
    remediation: str = "Remove the file from the web root and block it in the web server configuration."


CHECKS: list[Check] = [
    Check("/.git/HEAD", "Git repository exposed (.git)", "high", r"^ref: refs/|^[0-9a-f]{40}\s*$",
          cwe=527, remediation="Delete the .git folder from the web root, or deny '/.git' in the web server. "
                               "Attackers can download the whole source code and its history."),
    Check("/.git/config", "Git configuration exposed", "high", r"\[core\]", cwe=527),
    Check("/.svn/entries", "Subversion metadata exposed (.svn)", "high", r"^\d+\s*$|<wc-entries", cwe=527),
    Check("/.hg/requires", "Mercurial metadata exposed (.hg)", "high", r"revlogv1|store|fncache", cwe=527),
    Check("/.env", "Environment file exposed (.env)", "high", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", cwe=538,
          remediation="Remove .env from the web root and ROTATE every secret it contains."),
    Check("/.env.local", "Environment file exposed (.env.local)", "high", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*="),
    Check("/.env.production", "Environment file exposed (.env.production)", "high", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*="),
    Check("/config.php.bak", "PHP config backup exposed", "high", r"<\?php"),
    Check("/wp-config.php.bak", "WordPress config backup exposed", "high", r"<\?php|DB_PASSWORD"),
    Check("/index.php~", "Editor backup of PHP source exposed", "high", r"<\?php"),
    Check("/web.config", "IIS web.config exposed", "medium", r"<configuration"),
    Check("/.htaccess", "Apache .htaccess exposed", "low", r"(?im)^\s*(RewriteRule|Deny|Allow|AuthType|Options)\b"),
    Check("/.DS_Store", "macOS .DS_Store file exposed (lists folder content)", "low", r"^\x00\x00\x00\x01Bud1"),
    Check("/backup.zip", "Backup archive exposed", "high", r"^PK\x03\x04"),
    Check("/backup.tar.gz", "Backup archive exposed", "high", r"^\x1f\x8b"),
    Check("/site.zip", "Backup archive exposed", "high", r"^PK\x03\x04"),
    Check("/www.zip", "Backup archive exposed", "high", r"^PK\x03\x04"),
    Check("/db.sql", "Database dump exposed", "high", r"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump"),
    Check("/dump.sql", "Database dump exposed", "high", r"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump"),
    Check("/backup.sql", "Database dump exposed", "high", r"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump"),
    Check("/phpinfo.php", "phpinfo() page exposed", "medium", r"PHP Version|phpinfo\(\)", cwe=200,
          remediation="Delete phpinfo pages from production."),
    Check("/server-status", "Apache server-status exposed", "medium", r"Apache Server Status", cwe=200,
          wstg="WSTG-CONF-05", remediation="Restrict /server-status to localhost."),
    Check("/actuator/env", "Spring Boot actuator /env exposed", "high", r"propertySources|activeProfiles",
          cwe=215, wstg="WSTG-CONF-05", remediation="Expose only health/info actuator endpoints, behind auth."),
    Check("/actuator/heapdump", "Spring Boot heap dump exposed", "high", r"^JAVA PROFILE", cwe=215,
          wstg="WSTG-CONF-05", remediation="Disable the heapdump actuator endpoint."),
    Check("/metrics", "Prometheus metrics exposed", "medium", r"(?m)^# (HELP|TYPE) \w+", cwe=200,
          wstg="WSTG-CONF-05", remediation="Serve /metrics on an internal port or protect it with authentication."),
    Check("/debug/pprof/", "Go pprof debug endpoint exposed", "medium", r"Types of profiles available", cwe=215,
          wstg="WSTG-CONF-05"),
    Check("/.aws/credentials", "AWS credentials file exposed", "critical", r"aws_access_key_id", cwe=522),
    Check("/id_rsa", "SSH private key exposed", "critical", r"-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY-----", cwe=522),
]
# directories: listing enabled is a finding (CWE-548)
LISTING_DIRS = ["/ftp/", "/backup/", "/backups/", "/uploads/", "/files/", "/logs/", "/tmp/"]
LISTING_RE = re.compile(r"<title>\s*(Index of|Directory listing for|listing directory)\b|"
                        r"\bParent Directory\b|<h1>Index of /", re.I)
# metafiles: not findings, they feed the asset list
META = {"/robots.txt": r"(?im)^\s*(user-agent|disallow|allow|sitemap)\s*:",
        "/sitemap.xml": r"<urlset|<sitemapindex",
        "/.well-known/security.txt": r"(?im)^\s*contact\s*:",
        "/swagger.json": r"\"(swagger|openapi)\"\s*:", "/openapi.json": r"\"(swagger|openapi)\"\s*:",
        "/v2/api-docs": r"\"swagger\"\s*:", "/v3/api-docs": r"\"openapi\"\s*:",
        "/api-docs": r"swagger|openapi", "/graphql": r"graphql|\"errors\"\s*:"}
SECRET_LINE = re.compile(r"(?im)^(\s*[A-Z0-9_]*(?:PASS|SECRET|KEY|TOKEN|PWD)[A-Z0-9_]*\s*[=:]\s*)(.+)$")


def redact(text: str) -> str:
    """'DB_PASSWORD=hunter2secret' -> 'DB_PASSWORD=hu…(redacted)'."""
    return SECRET_LINE.sub(lambda m: m.group(1) + m.group(2)[:2] + "…(redacted)", text)


def _sig(r: httpx.Response) -> tuple[int, int]:
    return r.status_code, len(r.content) // 64          # size bucket, tolerant to small changes


@register
class ExposedFiles(Plugin):
    meta = PluginMeta(id="recon.exposed_files", name="Exposed files and metafiles", category="recon",
                      wstg=("WSTG-CONF-04", "WSTG-INFO-03", "WSTG-CONF-05"),
                      description="Looks for .git, .env, backups, dumps, debug pages, directory listing, "
                                  "robots/sitemap/OpenAPI, with soft-404 detection.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return is_live(target, ctx)

    def _get(self, ctx: Context, url: str, follow: bool = False) -> httpx.Response | None:
        try:
            return ctx.http.get(url, plugin=self.meta.id, follow=follow, max_bytes=MAX_BYTES)
        except OutOfScopeError:
            return None          # excluded path: skip it (already audited), never retry another way
        except httpx.HTTPError:
            return None

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        base = target.base_url
        soft = set()
        for probe in (f"/warden-{_rnd.token_hex(6)}", f"/warden-{_rnd.token_hex(6)}.zip"):
            r = self._get(ctx, base + probe)
            if r is not None and r.status_code == 200:
                soft.add(_sig(r))
        if soft and ctx.log:
            ctx.log(f"{base}: soft-404 detected (unknown paths answer 200) - content checks only")

        for c in CHECKS:
            r = self._get(ctx, base + c.path)
            if r is None or r.status_code != 200 or _sig(r) in soft:
                continue
            body = r.content.decode("latin-1")
            if not re.search(c.validator, body):
                continue
            ev = evidence(r, c.title)
            if "\x00" not in body[:400] and not body.startswith(("PK\x03\x04", "\x1f\x8b")):
                ev["response"] += "\n\n" + redact(body[:400])          # text file: show it, secrets hidden
            res.findings.append(finding(
                c.title, c.severity, str(r.url),
                f"{c.path} is publicly readable and its content matches a real {c.path.rsplit('/', 1)[-1] or c.path} "
                "file (not a generic error page).",
                wstg=[c.wstg], cwe=[c.cwe], owasp=["A05:2021"], remediation=c.remediation, evidence_=[ev],
                data={"path": c.path, "size": len(r.content)}))
            res.assets.append(AssetOut(kind="path", value=str(r.url), data={"exposed": c.title, "in_scope": True}))

        for d in LISTING_DIRS:
            r = self._get(ctx, base + d)
            if r is None or r.status_code != 200 or not LISTING_RE.search(r.text[:20000]):
                continue
            entries = re.findall(r"href=\"([^\"?#]+)\"", r.text[:50000])[:50]
            res.findings.append(finding(
                f"Directory listing enabled: {d}", "medium", str(r.url),
                f"{d} shows the list of its files ({len(entries)} links), which helps attackers find "
                "backups and private documents.",
                wstg=["WSTG-CONF-04"], cwe=[548], owasp=["A05:2021"],
                remediation="Disable directory listing (nginx 'autoindex off', Apache 'Options -Indexes').",
                evidence_=[evidence(r, "directory listing", body=True)], data={"entries": entries}))
            for e in entries:
                if not e.startswith(("http:", "https:", "..")):
                    res.assets.append(AssetOut(kind="path", value=urljoin(str(r.url), e), data={"source": d}))

        for path, rx in META.items():
            r = self._get(ctx, base + path, follow=True)     # /api-docs -> /api-docs/ (every hop is scope-checked)
            if r is None or r.status_code != 200 or _sig(r) in soft or not re.search(rx, r.text[:50000]):
                continue
            kind = "endpoint" if "api" in path or path.endswith(".json") or path == "/graphql" else "path"
            res.assets.append(AssetOut(kind=kind, value=base + path, data={"metafile": True}))
            if path == "/robots.txt":
                for p in re.findall(r"(?im)^\s*(?:dis)?allow\s*:\s*(\S+)", r.text):
                    if p not in ("/", "*"):
                        res.assets.append(AssetOut(kind="path", value=base + p.replace("*", ""),
                                                   data={"source": "robots.txt"}))
            if path == "/sitemap.xml":
                for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text)[:200]:
                    res.assets.append(AssetOut(kind="path", value=loc, data={"source": "sitemap.xml"}))
        return res

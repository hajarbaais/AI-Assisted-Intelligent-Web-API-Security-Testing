"""Optional external-tool wrappers (Member A, Sprint 3, epic E6).

Thin adapters around well-known scanners. Each one:
- is skipped cleanly (no error) when the binary is not installed;
- is restricted to in-scope URLs, and routes through the scope-firewall proxy when
  WARDEN_PROXY_URL is set (otherwise it is limited to the target host, with a warning);
- parses the tool's machine output into WARDEN findings.

Tool results are candidates: nuclei/dalfox-grep land as 'probable'; sqlmap and
dalfox-verified (which trigger the bug) land as 'verified'.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from urllib.parse import urlsplit, urlunsplit

from warden.config import settings
from warden.core.http import OutOfScopeError
from warden.core.plugin import Context, FindingOut, Plugin, PluginMeta, PluginResult, Target, register

_SEV = {"critical", "high", "medium", "low", "info"}


class ExternalTool(Plugin):
    bin_name = ""
    tool_timeout = 600

    def available(self) -> bool:
        return shutil.which(self.bin_name) is not None

    def applies_to(self, target: Target, ctx: Context) -> bool:
        from warden.plugins.recon._common import is_live
        return self.available() and is_live(target, ctx)

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        if not self.available():
            if ctx.log:
                ctx.log(f"{self.meta.id}: '{self.bin_name}' not installed - skipped", "info")
            return res
        if settings.proxy_url is None and ctx.log:
            ctx.log(f"{self.meta.id}: no WARDEN_PROXY_URL set; limiting '{self.bin_name}' to the target host",
                    "warning")
        try:
            self._scan(target, ctx, res)
        except OutOfScopeError:
            raise
        except Exception as exc:                       # a tool crash must not break the scan
            res.errors.append(f"{self.meta.id}: {type(exc).__name__}: {str(exc)[:150]}")
        if ctx.log:
            ctx.log(f"{self.meta.id}: {len(res.findings)} finding(s) from {self.bin_name}")
        return res

    def _invoke(self, args: list[str]) -> str:
        try:
            p = subprocess.run([shutil.which(self.bin_name), *args], capture_output=True,
                               text=True, timeout=self.tool_timeout)
            return (p.stdout or "") + "\n" + (p.stderr or "")
        except subprocess.TimeoutExpired as e:
            return e.stdout if isinstance(e.stdout, str) else ""
        except Exception:
            return ""

    def _endpoints(self, target: Target, ctx: Context):
        """In-scope endpoints (url, data) for this target, deduped by path."""
        out, seen = [], set()
        for a in ctx.assets:
            if a.kind != "endpoint":
                continue
            d = a.data
            u = d.get("url", "")
            if not u.startswith(target.base_url) or d.get("in_scope") is False:
                continue
            key = u.split("?")[0].split("#")[0]
            if key in seen:
                continue
            try:
                if not ctx.http.guard.check(u).allowed:
                    continue
            except Exception:
                continue
            seen.add(key)
            out.append((u, d))
        return out

    def _scan(self, target: Target, ctx: Context, res: PluginResult) -> None:
        raise NotImplementedError


# ------------------------------------------------------------------ nuclei
@register
class Nuclei(ExternalTool):
    bin_name = "nuclei"
    meta = PluginMeta(id="tools.nuclei", name="nuclei templates", category="web_vulns", intensity="intrusive",
                      wstg=(), description="Runs nuclei templates against the target (optional external tool).")

    def _scan(self, target, ctx, res):
        args = ["-u", target.base_url, "-jsonl", "-silent", "-duc"]
        if settings.proxy_url:
            args += ["-proxy", settings.proxy_url]
        res.findings += self._parse(self._invoke(args))

    @staticmethod
    def _parse(out: str):
        findings = []
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            info = d.get("info") or {}
            sev = (info.get("severity") or "info").lower()
            cls = info.get("classification") or {}
            cwe = [int(re.sub(r"\D", "", c)) for c in (cls.get("cwe-id") or []) if re.search(r"\d", c)]
            findings.append(FindingOut(
                title=f"[nuclei] {info.get('name') or d.get('template-id', 'finding')}",
                severity=sev if sev in _SEV else "info",
                url=d.get("matched-at") or d.get("host") or "", status="probable",
                description=(info.get("description") or "").strip() or f"nuclei template {d.get('template-id')}",
                remediation=info.get("remediation") or None, wstg=[], cwe=cwe, owasp=[],
                evidence=[{"request": d.get("request") or "",
                           "response": (d.get("response") or "")[:600], "note": f"template {d.get('template-id')}"}],
                data={"tool": "nuclei", "template": d.get("template-id"), "tags": info.get("tags")}))
        return findings


# ------------------------------------------------------------------ dalfox
@register
class Dalfox(ExternalTool):
    bin_name = "dalfox"
    tool_timeout = 300
    meta = PluginMeta(id="tools.dalfox", name="dalfox XSS", category="web_vulns", intensity="intrusive",
                      wstg=("WSTG-INPV-01",),
                      description="Runs the dalfox XSS scanner on endpoints with parameters (optional).")

    def _scan(self, target, ctx, res):
        n = 0
        for url, d in self._endpoints(target, ctx):
            if "?" not in url and not d.get("params"):
                continue
            scan_url = url if "?" in url else _with_dummy_query(url, d)
            if scan_url is None:
                continue
            args = ["url", scan_url, "--format", "json", "--silence", "--no-spinner", "--skip-bav"]
            if settings.proxy_url:
                args += ["--proxy", settings.proxy_url]
            res.findings += self._parse(self._invoke(args), scan_url)
            n += 1
            if n >= 5:
                break

    @staticmethod
    def _parse(out: str, url: str = ""):
        try:
            arr = json.loads(out[out.index("["):out.rindex("]") + 1])
        except (ValueError, json.JSONDecodeError):
            return []
        findings = []
        for poc in arr:
            if not isinstance(poc, dict):
                continue
            sev = (poc.get("severity") or "high").lower()
            verified = str(poc.get("type", "")).upper() in ("V", "VERIFY")
            findings.append(FindingOut(
                title=f"[dalfox] XSS ({poc.get('type', 'PoC')})",
                severity=sev if sev in _SEV else "high",
                url=poc.get("data") or url, status="verified" if verified else "probable",
                description=poc.get("message_str") or "dalfox proof-of-concept XSS",
                remediation="Context-encode output on the page and set a strict Content-Security-Policy.",
                wstg=["WSTG-INPV-01"], cwe=[79], owasp=["A03:2021-Injection"],
                evidence=[{"request": poc.get("poc") or poc.get("data") or "",
                           "response": poc.get("evidence") or "", "note": f"dalfox {poc.get('inject_type', '')}"}],
                data={"tool": "dalfox", "poc_type": poc.get("type")}))
        return findings


# ------------------------------------------------------------------ sqlmap
@register
class Sqlmap(ExternalTool):
    bin_name = "sqlmap"
    meta = PluginMeta(id="tools.sqlmap", name="sqlmap", category="web_vulns", intensity="intrusive",
                      wstg=("WSTG-INPV-05",),
                      description="Confirms SQL injection with sqlmap on endpoints with parameters (optional).")

    def _scan(self, target, ctx, res):
        n = 0
        for url, d in self._endpoints(target, ctx):
            scan_url = _sqlmap_url(url, d)
            if scan_url is None:
                continue
            args = ["-u", scan_url, "--batch", "--level", "1", "--risk", "1",
                    "--technique=BEU", "--disable-coloring", "-v", "0"]
            if settings.proxy_url:
                args += ["--proxy", settings.proxy_url]
            res.findings += self._parse(self._invoke(args), scan_url)
            n += 1
            if n >= 3:
                break

    @staticmethod
    def _parse(out: str, url: str = ""):
        if not re.search(r"is vulnerable|identified the following injection point|back-end DBMS", out, re.I):
            return []
        params = re.findall(r"Parameter:\s*([^\n(]+?)(?:\s*\(|\n)", out)
        types = "; ".join(sorted(set(t.strip() for t in re.findall(r"Type:\s*(.+)", out))))[:300]
        m = re.search(r"back-end DBMS:\s*(.+)", out)
        dbms = m.group(1).strip() if m else "unknown"
        return [FindingOut(
            title="[sqlmap] SQL injection confirmed", severity="critical", url=url, status="verified",
            description=f"sqlmap confirmed SQL injection (parameter(s): {', '.join(p.strip() for p in params) or 'n/a'}; "
                        f"DBMS: {dbms}; techniques: {types or 'n/a'}).",
            remediation="Use parameterised queries / prepared statements; apply a least-privilege DB account.",
            wstg=["WSTG-INPV-05"], cwe=[89], owasp=["A03:2021-Injection"],
            evidence=[{"request": f"sqlmap -u {url}", "response": out[-800:], "note": "sqlmap output"}],
            data={"tool": "sqlmap", "parameters": [p.strip() for p in params], "dbms": dbms})]


def _with_dummy_query(url: str, d: dict):
    qs = [p["name"] for p in (d.get("params") or []) if p.get("location") == "query"]
    if not qs:
        return None
    u = urlsplit(url)
    return urlunsplit((u.scheme, u.netloc, u.path, "&".join(f"{n}=1" for n in qs), ""))


def _sqlmap_url(url: str, d: dict):
    """Build a concrete URL for sqlmap: query params listed, path params filled with their
    example and marked with '*' so sqlmap injects there."""
    params = d.get("params") or []
    u = urlsplit(url)
    path = d.get("path_template") or u.path
    marked = False
    for p in params:
        if p.get("location") == "path" and "{" + p["name"] + "}" in path:
            val = str(p.get("example") or "1") + "*"
            path = path.replace("{" + p["name"] + "}", val)
            marked = True
    query = "&".join(f"{p['name']}={p.get('example') or 1}" for p in params if p.get("location") == "query")
    if not marked and not query:
        return None
    return urlunsplit((u.scheme, u.netloc, path, query, ""))

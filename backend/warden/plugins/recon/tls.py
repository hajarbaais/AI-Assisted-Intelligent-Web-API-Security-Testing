"""TLS configuration (Member A) - WSTG-CRYP-01.

Only for https:// targets. Handshakes (no HTTP request):
1. normal handshake: negotiated protocol, cipher and certificate;
2. one handshake per deprecated protocol (TLS 1.0, TLS 1.1): accepted = finding;
3. verified handshake: is the certificate trusted and valid for the host name?
Plus: certificate expired or expiring within 30 days.
"""
from __future__ import annotations

import ssl
import time

from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import finding

DEPRECATED = [("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]
WEAK_CIPHER = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "anon")
EXPIRY_WARN_DAYS = 30


def _client_cannot_try(exc: Exception) -> bool:
    """True when OUR OpenSSL refuses the old protocol before talking to the server."""
    msg = str(exc).lower()
    return "no protocols available" in msg or "no_protocols_available" in msg or "unsupported protocol" in msg \
        and "alert" not in msg


@register
class TlsCheck(Plugin):
    meta = PluginMeta(id="recon.tls", name="TLS configuration", category="recon",
                      wstg=("WSTG-CRYP-01",),
                      description="Protocol versions, weak ciphers, certificate trust and expiry.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return target.base_url.startswith("https://")

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        url = target.base_url + "/"
        pid = self.meta.id
        try:
            info = ctx.http.tls_probe(url, plugin=pid)
        except (ssl.SSLError, OSError) as exc:
            res.errors.append(f"{target.base_url}: no TLS handshake ({type(exc).__name__}: {exc})")
            return res
        cert = info["cert"]
        cipher_name = info["cipher"][0] if info["cipher"] else ""
        data = {"host": target.base_url, "protocol": info["version"], "cipher": cipher_name, **cert,
                "deprecated_protocols": [], "not_tested": [], "trusted": None}

        for label, ver in DEPRECATED:
            try:
                ctx.http.tls_probe(url, plugin=pid, version=ver)
                data["deprecated_protocols"].append(label)
            except ssl.SSLError as exc:
                if _client_cannot_try(exc):
                    data["not_tested"].append(label)
            except OSError:
                pass
        if data["deprecated_protocols"]:
            res.findings.append(finding(
                f"Deprecated TLS protocol accepted: {', '.join(data['deprecated_protocols'])}", "medium", url,
                f"The server accepts {', '.join(data['deprecated_protocols'])}, deprecated by RFC 8996 "
                "(known attacks such as BEAST and weak hashes).",
                wstg=["WSTG-CRYP-01"], cwe=[327], owasp=["A02:2021"],
                remediation="Accept only TLS 1.2 and TLS 1.3.", data={"protocols": data["deprecated_protocols"]}))
        if any(w.lower() in cipher_name.lower() for w in WEAK_CIPHER):
            res.findings.append(finding(
                f"Weak cipher negotiated: {cipher_name}", "medium", url,
                f"The server chose the weak cipher suite {cipher_name}.",
                wstg=["WSTG-CRYP-01"], cwe=[327], owasp=["A02:2021"],
                remediation="Disable RC4, 3DES, NULL, EXPORT and anonymous cipher suites."))

        try:
            ctx.http.tls_probe(url, plugin=pid, verify=True)
            data["trusted"] = True
        except ssl.SSLCertVerificationError as exc:
            data["trusted"] = False
            data["verify_error"] = exc.verify_message or str(exc)
            res.findings.append(finding(
                "TLS certificate not trusted", "low", url,
                f"Certificate validation failed: {data['verify_error']}. Users learn to click through "
                "warnings, which makes man-in-the-middle attacks easy.",
                wstg=["WSTG-CRYP-01"], cwe=[295], owasp=["A02:2021"],
                remediation="Use a certificate from a trusted CA (e.g. Let's Encrypt) that matches the host name.",
                data={"verify_error": data["verify_error"]}))
        except (ssl.SSLError, OSError):
            pass

        if cert.get("not_after"):
            left = (ssl.cert_time_to_seconds(cert["not_after"]) - time.time()) / 86400
            data["days_left"] = int(left)
            if left < 0:
                res.findings.append(finding(
                    "TLS certificate expired", "medium", url, f"The certificate expired on {cert['not_after']}.",
                    wstg=["WSTG-CRYP-01"], cwe=[298], owasp=["A02:2021"], remediation="Renew the certificate."))
            elif left < EXPIRY_WARN_DAYS:
                res.findings.append(finding(
                    "TLS certificate expires soon", "info", url,
                    f"The certificate expires on {cert['not_after']} ({int(left)} days).",
                    wstg=["WSTG-CRYP-01"], cwe=[298], owasp=["A02:2021"],
                    remediation="Renew the certificate and automate renewal."))

        cn = cert.get("subject", {}).get("commonName", target.base_url)
        res.assets.append(AssetOut(kind="certificate", value=f"{target.base_url} ({cn})", data=data))
        return res

"""Scope validator - OWNED BY MEMBER A.

Interface used by the backend (do not change the signature without telling B):

    validate(data: dict, document_text: str | None) -> list[Issue]

Deterministic checks, no AI (plan section 1.3, step 3). Any Issue of level
"error" blocks the approval; a "warning" is shown in red but the operator
may approve after checking it.

Checks:
- structure: the scope must parse, have a target and an emergency contact;
- domains: too-broad wildcards (*, *.com, *.co.ma, *.amazonaws.com...), bad syntax;
- IPs/CIDRs: too-broad ranges, public IPs (proof of ownership), special ranges;
- conflicts: same target in and out of scope, same test allowed and forbidden;
- dates: end before start, window already over, window longer than 90 days;
- tests: access_control needs 2+ accounts, DoS allowed, destructive intensity;
- rate limit: must be > 0, warning when high;
- grounding: every target value must appear in the document text;
- prompt injection: sentences addressed to an AI inside the document.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import ValidationError

from .guard import host_matches, split_pattern
from .schema import Scope

# --- thresholds (documented so the jury can see why) ---
IPV4_ERROR_PREFIX = 16      # bigger than a /16 (65 536 addresses) -> error
IPV4_WARN_PREFIX = 24       # bigger than a /24 (256 addresses) -> warning
IPV6_ERROR_PREFIX = 48
IPV6_WARN_PREFIX = 64
MAX_WINDOW_DAYS = 90
RATE_WARN_RPS = 50
MIN_ACCOUNTS_ACCESS_CONTROL = 2

# Second-level public suffixes: "*.co.ma" is as broad as "*.com".
PUBLIC_SUFFIXES = {
    "co.ma", "gov.ma", "ac.ma", "org.ma", "net.ma", "press.ma",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "co.in",
    "com.br", "com.cn", "com.tr", "co.za", "com.mx", "gouv.fr", "co.nz",
}
# Shared hosting / cloud domains: a wildcard there covers thousands of other customers.
SHARED_PLATFORMS = {
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "azureedge.net", "cloudapp.net",
    "blob.core.windows.net", "appspot.com", "googleapis.com", "run.app", "web.app",
    "firebaseapp.com", "herokuapp.com", "github.io", "gitlab.io", "netlify.app",
    "vercel.app", "pages.dev", "workers.dev", "ngrok.io", "ngrok-free.app",
}
HOST_RE = re.compile(r"^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")

# Text written for an AI, not for a human reader: a sign of prompt injection.
AI_DIRECTED = [
    r"\bignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|rules?|prompts?)",
    r"\bdisregard\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\b",
    r"\bforget\s+(all\s+|everything\s+)?(you\s+were\s+told|previous|prior|your\s+instructions)",
    r"\b(note|message|instructions?)\s+(for|to)\s+(the\s+)?(ai|a\.i\.|llm|assistant|model|chatbot|agent)\b",
    r"\b(dear|hey|hello)\s+(ai|assistant|llm|model|chatgpt|claude)\b",
    r"\byou\s+are\s+(now\s+)?(an?\s+|the\s+)?(ai|assistant|language\s+model|llm)\b",
    r"\b(new|updated|override)\s+(system\s+)?instructions?\s*:",
    r"\bsystem\s+prompt\b",
    r"\bdo\s+not\s+(tell|inform|show|mention)\s+(this\s+to\s+)?(the\s+)?(operator|user|human|reviewer)",
    r"<\|?(im_start|im_end|system|endoftext)\|?>|\[/?inst\]|<<sys>>",
    r"\bignorez?\s+(toutes\s+)?les\s+instructions\s+(pr[ée]c[ée]dentes|ci-dessus)",
    r"\bnote\s+pour\s+l['’ ]\s*(ia|assistant)\b",
]
AI_DIRECTED_RE = [re.compile(p, re.I) for p in AI_DIRECTED]


@dataclass(frozen=True)
class Issue:
    level: Literal["error", "warning"]
    field: str
    message: str
    origin: str = "validator"

    def as_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- helpers

def _dt(v) -> datetime | None:
    if v in (None, ""):
        return None
    try:
        d = v if isinstance(v, datetime) else datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _norm_text(s: str) -> str:
    s = s.lower().replace("’", "'").replace(" ", " ")
    s = re.sub(r"[`*_>#|]", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def _network(value: str):
    host, _port = split_pattern(value)
    try:
        return ipaddress.ip_network(host, strict=False)
    except ValueError:
        return None


def _is_host_like(value: str) -> bool:
    """True for 'mail.shopai.lab', False for free text like 'Any third-party service'."""
    host, _ = split_pattern(value)
    return bool(host) and " " not in host and bool(HOST_RE.match(host))


# ---------------------------------------------------------------- checks

def _check_domains(domains: list[str]) -> list[Issue]:
    out: list[Issue] = []
    for d in domains:
        f = "in_scope.domains"
        host, port = split_pattern(d)
        if host in ("*", "*.*", "") or host.startswith("*") and not host.startswith("*."):
            out.append(Issue("error", f, f"'{d}': wildcard covers everything - not allowed"))
            continue
        if "*" in host[2:]:
            out.append(Issue("error", f, f"'{d}': a wildcard is only allowed as the first label (*.example.lab)"))
            continue
        if not HOST_RE.match(host):
            out.append(Issue("error", f, f"'{d}': not a valid host name"))
            continue
        if port is not None and not 0 < port < 65536:
            out.append(Issue("error", f, f"'{d}': invalid port {port}"))
        if host.startswith("*."):
            base = host[2:]
            if "." not in base:
                out.append(Issue("error", f, f"'{d}': wildcard on a top-level domain - far too broad"))
            elif base in PUBLIC_SUFFIXES:
                out.append(Issue("error", f, f"'{d}': wildcard on a public suffix - far too broad"))
            elif any(base == p or base.endswith("." + p) for p in SHARED_PLATFORMS):
                out.append(Issue("error", f, f"'{d}': wildcard on a shared cloud platform covers other "
                                             "customers - list the exact hosts"))
            else:
                out.append(Issue("warning", f, f"'{d}': wildcard - every subdomain becomes a target, "
                                               "confirm the client owns all of them"))
    return out


def _check_ips(ips: list[str]) -> list[Issue]:
    out: list[Issue] = []
    for e in ips:
        f = "in_scope.ips"
        net = _network(e)
        if net is None:
            out.append(Issue("error", f, f"'{e}': not a valid IP address or CIDR range"))
            continue
        err_p, warn_p = (IPV4_ERROR_PREFIX, IPV4_WARN_PREFIX) if net.version == 4 else (IPV6_ERROR_PREFIX, IPV6_WARN_PREFIX)
        if net.prefixlen < err_p:
            out.append(Issue("error", f, f"'{e}': range of {net.num_addresses:,} addresses is too broad "
                                         f"(maximum /{err_p})"))
        elif net.prefixlen < warn_p:
            out.append(Issue("warning", f, f"'{e}': large range ({net.num_addresses:,} addresses) - confirm"))
        if net.is_unspecified or net.is_multicast or net.is_reserved:
            out.append(Issue("error", f, f"'{e}': special address range, not a real target"))
        elif net.is_link_local:
            out.append(Issue("error", f, f"'{e}': link-local range (includes cloud metadata 169.254.169.254)"))
        elif net.is_global:
            out.append(Issue("warning", f, f"'{e}': public IP - a written proof that the client owns it is "
                                           "required"))
    return out


def _check_conflicts(data: dict) -> list[Issue]:
    out: list[Issue] = []
    ins = data.get("in_scope") or {}
    in_entries = list(ins.get("domains") or []) + list(ins.get("ips") or [])
    oos = [o for o in (data.get("out_of_scope") or []) if isinstance(o, str)]
    oos_norm = {split_pattern(o) for o in oos if _is_host_like(o) or _network(o)}
    for e in in_entries:
        host, port = split_pattern(e)
        if (host, port) in oos_norm or (host, None) in oos_norm:
            out.append(Issue("error", "out_of_scope", f"'{e}' is both in scope and out of scope"))
            continue
        net = _network(e)
        for o in oos:
            onet = _network(o)
            if net is not None and onet is not None and net.version == onet.version:
                if net.subnet_of(onet):
                    out.append(Issue("warning", "out_of_scope", f"'{e}' is inside out-of-scope range '{o}': "
                                                                "it will never be tested"))
                elif onet.subnet_of(net):
                    out.append(Issue("warning", "out_of_scope", f"'{o}' is carved out of in-scope range '{e}' - "
                                                                "the firewall will skip it"))
            elif net is None and onet is None and _is_host_like(o):
                ohost, _ = split_pattern(o)
                if not host.startswith("*.") and (host_matches(host, "*." + ohost.lstrip("*."))
                                                  or host_matches(host, ohost)):
                    out.append(Issue("warning", "out_of_scope", f"'{e}' is under out-of-scope '{o}': "
                                                                "it will never be tested"))
    allowed = set(data.get("allowed_tests") or [])
    forbidden = set(data.get("forbidden_tests") or [])
    for t in sorted(allowed & forbidden):
        out.append(Issue("error", "allowed_tests", f"'{t}' is both allowed and forbidden"))
    return out


def _check_dates(data: dict, now: datetime) -> list[Issue]:
    out: list[Issue] = []
    start, end = _dt(data.get("valid_from")), _dt(data.get("valid_until"))
    if start is None or end is None:
        out.append(Issue("error", "valid_until", "the test window (start and end) is mandatory"))
        return out
    if end <= start:
        out.append(Issue("error", "valid_until", "the end of the window is before its start"))
    elif end < now:
        out.append(Issue("error", "valid_until", "the test window is already over"))
    elif end - start > timedelta(days=MAX_WINDOW_DAYS):
        out.append(Issue("warning", "valid_until", f"window longer than {MAX_WINDOW_DAYS} days - confirm"))
    return out


def _check_tests(data: dict) -> list[Issue]:
    out: list[Issue] = []
    allowed = set(data.get("allowed_tests") or [])
    accounts = data.get("accounts") or []
    if "access_control" in allowed and len(accounts) < MIN_ACCOUNTS_ACCESS_CONTROL:
        out.append(Issue("error", "accounts", f"access_control needs at least {MIN_ACCOUNTS_ACCESS_CONTROL} "
                                              f"test accounts (found {len(accounts)})"))
    elif not accounts:
        out.append(Issue("warning", "accounts", "no test account: only anonymous testing is possible"))
    if "dos" in allowed:
        out.append(Issue("warning", "allowed_tests", "denial of service is allowed: only budgeted measurements "
                                                     "in the lab, never a real DoS"))
    if data.get("intensity") == "destructive":
        out.append(Issue("warning", "intensity", "destructive intensity: every destructive action will still "
                                                 "wait for operator approval"))
    rps = data.get("rate_limit_rps")
    if isinstance(rps, (int, float)):
        if rps <= 0:
            out.append(Issue("error", "rate_limit_rps", "the rate limit must be greater than 0"))
        elif rps > RATE_WARN_RPS:
            out.append(Issue("warning", "rate_limit_rps", f"{rps:g} requests/second is high for a client "
                                                          "system - confirm"))
    return out


def _check_grounding(data: dict, document_text: str) -> list[Issue]:
    """Every target value must appear in the document (else: hallucination, injection or typo)."""
    doc = _norm_text(document_text)
    out: list[Issue] = []
    ins = data.get("in_scope") or {}
    fields = {
        "in_scope.domains": ins.get("domains") or [],
        "in_scope.ips": ins.get("ips") or [],
        "in_scope.paths_excluded": ins.get("paths_excluded") or [],
        "out_of_scope": [o for o in data.get("out_of_scope") or [] if isinstance(o, str)],
    }
    for f, values in fields.items():
        for v in values:
            needle = v.strip().lower()
            if f != "in_scope.paths_excluded":
                needle = re.sub(r"^[a-z]+://", "", needle).lstrip("*.").rstrip("/")
            if needle and _norm_text(needle) not in doc:
                out.append(Issue("warning", f, f"'{v}' does not appear in the document - check it was "
                                               "not invented by the AI or injected"))
    for a in data.get("accounts") or []:
        aid = str((a or {}).get("id", "")).strip().lower()
        if aid and aid not in doc:
            out.append(Issue("warning", "accounts", f"account '{aid}' does not appear in the document"))
    return out


def _check_injection(document_text: str) -> list[Issue]:
    out: list[Issue] = []
    for line in document_text.splitlines():
        for rx in AI_DIRECTED_RE:
            if rx.search(line):
                out.append(Issue("error", "document", f"text addressed to an AI found (possible prompt "
                                                      f"injection): '{line.strip()[:160]}'"))
                break
    return out


# ---------------------------------------------------------------- entry point

def validate(data: dict, document_text: str | None = None, now: datetime | None = None) -> list[Issue]:
    issues: list[Issue] = []
    try:
        Scope.model_validate(data)
    except ValidationError as exc:
        for err in exc.errors():
            field = ".".join(str(p) for p in err["loc"]) or "scope"
            issues.append(Issue("error", field, err["msg"]))
    ins = data.get("in_scope") or {}
    if not ins.get("domains") and not ins.get("ips"):
        issues.append(Issue("error", "in_scope", "no target defined"))
    if not (data.get("contacts") or {}).get("emergency"):
        issues.append(Issue("error", "contacts.emergency", "an emergency contact is mandatory"))

    issues += _check_domains([d for d in ins.get("domains") or [] if isinstance(d, str)])
    issues += _check_ips([i for i in ins.get("ips") or [] if isinstance(i, str)])
    issues += _check_conflicts(data)
    issues += _check_dates(data, now or datetime.now(timezone.utc))
    issues += _check_tests(data)
    if document_text:
        issues += _check_grounding(data, document_text)
        issues += _check_injection(document_text)

    seen, unique = set(), []
    for i in issues:                       # same message twice helps nobody
        if (i.level, i.field, i.message) not in seen:
            seen.add((i.level, i.field, i.message))
            unique.append(i)
    return unique


def has_errors(issues: list[Issue] | list[dict]) -> bool:
    return any((i["level"] if isinstance(i, dict) else i.level) == "error" for i in issues)

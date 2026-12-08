"""Secret masking: passwords, tokens and keys never reach the database, the UI or an LLM prompt.

Used by the runner (parameter examples, audit URLs) and before sending target data to the AI.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MASK = "***"

SENSITIVE_NAME = re.compile(
    r"pass(word|wd)?|pwd|secret|token|api[-_]?key|apikey|auth(?!ors?(\b|_|$))|session|sessid|cookie|jwt|bearer|"
    r"credential|private[-_]?key|(^|[-_])(otp|pin|sig)($|[-_])|csrf|xsrf|signature",
    re.I,
)

# value shapes that are secrets whatever the field name
SECRET_VALUE = [
    re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"),       # JWT
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),                   # Authorization header
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                              # AWS access key
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),                                    # GitHub token
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),                                         # API keys (OpenAI style)
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),                                         # Google API key
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]


def is_sensitive_name(name: str) -> bool:
    return bool(SENSITIVE_NAME.search(name or ""))


def mask_text(text: str | None) -> str | None:
    """Replace secret-looking substrings in free text."""
    if not text:
        return text
    for rx in SECRET_VALUE:
        text = rx.sub(MASK, text)
    return text


def mask_value(name: str, value: str | None) -> str | None:
    """Mask a parameter value: fully if the name is sensitive, otherwise only secret-looking parts."""
    if value is None:
        return None
    if is_sensitive_name(name):
        return MASK
    return mask_text(str(value))


def mask_url(url: str) -> str:
    """Mask sensitive query parameters, userinfo and secret-looking path segments of a URL."""
    try:
        p = urlsplit(url)
    except ValueError:
        return mask_text(url) or url
    netloc = p.netloc
    if "@" in netloc:
        netloc = MASK + "@" + netloc.rsplit("@", 1)[1]
    query = p.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode([(k, mask_value(k, v)) for k, v in pairs], safe="*")
    path = mask_text(p.path) or p.path
    return urlunsplit((p.scheme, netloc, path, query, p.fragment))

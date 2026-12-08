"""Path templates (ADR-004, decision 3, with Member A's review).

normalize_path("/api/Users/42") -> "/api/Users/{id}"

Segment rules, in order (no AI, deterministic):
    number                                   -> {id}
    UUID                                     -> {uuid}
    date YYYY-MM-DD                          -> {date}
    e-mail (also %40-encoded)                -> {email}
    hex, 16+ characters                      -> {hash}
    compound id: [\\w-]{8,}, 4+ digits, a dash -> {id}    (Juice Shop orderId 5267-f73dcd000abcc353)
    letters+digits mixed, 16-31 characters   -> {id}    (crAPI shortuuid kWEvtL5yHE5NYbWbeHjKUe)
    letters+digits mixed, 32+ characters     -> {token} (reset links, signed ids)

Then two rules that look at more than one path:
- a template known from a spec (OpenAPI) always wins: match_template();
- cardinality: at the same position under the same prefix, more than `threshold` different
  literal values are grouped into {param} (VAmPI /users/v1/name1, name2...): collapse_cardinality().
"""
from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

NUMBER = re.compile(r"^\d+$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
EMAIL = re.compile(r"^[^@/\s]+@[^@/\s]+\.[a-z]{2,}$", re.I)
HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)
COMPOUND = re.compile(r"^[\w-]{8,}$")
ALNUM = re.compile(r"^[A-Za-z0-9_-]+$")
PLACEHOLDER = re.compile(r"^\{[^/{}]+\}$")
STATIC_EXT = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot)$", re.I)


def segment_kind(seg: str) -> str | None:
    """Placeholder name for a path segment, or None if it is a literal."""
    if not seg or PLACEHOLDER.match(seg):
        return None
    s = unquote(seg)
    if NUMBER.match(s):
        return "id"
    if UUID.match(s):
        return "uuid"
    if DATE.match(s):
        return "date"
    if EMAIL.match(s):
        return "email"
    if HEX.match(s) and any(c.isdigit() for c in s):
        return "hash"
    digits = sum(c.isdigit() for c in s)
    if COMPOUND.match(s) and "-" in s and digits >= 4:
        return "id"
    if ALNUM.match(s) and len(s) >= 16 and digits and any(c.isalpha() for c in s):
        return "id" if len(s) < 32 else "token"
    return None


def normalize_path(path: str) -> str:
    path = urlsplit(path).path if "://" in path else path.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    out = []
    for seg in path.split("/"):
        k = segment_kind(seg)
        out.append("{" + k + "}" if k else seg)
    return "/".join(out) or "/"


def is_static(path: str) -> bool:
    return bool(STATIC_EXT.search(path.split("?", 1)[0]))


def _template_regex(template: str) -> re.Pattern:
    parts = [r"[^/]+" if PLACEHOLDER.match(seg) else re.escape(seg) for seg in template.split("/")]
    return re.compile("^" + "/".join(parts) + "/?$")


def match_template(path: str, templates: list[str]) -> str | None:
    """A known template (OpenAPI) matching this concrete path; the most specific one wins."""
    path = path.split("?", 1)[0]
    best, best_literals = None, -1
    for t in templates:
        if _template_regex(t).match(path):
            literals = sum(1 for seg in t.split("/") if seg and not PLACEHOLDER.match(seg))
            if literals > best_literals:
                best, best_literals = t, literals
    return best


def collapse_cardinality(templates: list[str], threshold: int = 5) -> dict[str, str]:
    """Map each template to its grouped form. Only templates that change are returned."""
    current = {t: t for t in templates}
    changed = True
    while changed:
        changed = False
        segs = {t: c.split("/") for t, c in current.items()}
        maxlen = max((len(v) for v in segs.values()), default=0)
        for pos in range(1, maxlen):
            groups: dict[tuple, set[str]] = {}
            for parts in segs.values():
                if len(parts) <= pos:
                    continue
                key = (tuple(parts[:pos]), len(parts), tuple(parts[pos + 1:]))
                groups.setdefault(key, set()).add(parts[pos])
            for key, values in groups.items():
                literals = {v for v in values if v and not PLACEHOLDER.match(v)}
                if len(literals) <= threshold:
                    continue
                prefix, length, suffix = key
                for t, parts in segs.items():
                    if (len(parts) == length and tuple(parts[:pos]) == prefix
                            and tuple(parts[pos + 1:]) == suffix and parts[pos] in literals):
                        parts[pos] = "{param}"
                        current[t] = "/".join(parts)
                        changed = True
            if changed:
                break
    return {t: c for t, c in current.items() if c != t}

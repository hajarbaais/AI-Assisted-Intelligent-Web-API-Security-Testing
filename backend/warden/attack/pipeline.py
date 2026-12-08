"""Findings pipeline helpers (Member A, Sprint 3): dedupe candidates before they are stored.

The same bug can be reported twice (two payloads, two plugins). We keep one finding per
(wstg, url-without-query, injected parameter), preferring the strongest status
(verified > probable > rejected) and merging the evidence.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from warden.core.plugin import FindingOut

STATUS_RANK = {"verified": 2, "probable": 1, "rejected": 0}


def _key(f: FindingOut) -> tuple:
    u = urlsplit(f.url)
    wstg = tuple(sorted(f.wstg))
    param = f.data.get("param") or f.data.get("parameter") or ""
    return (wstg, f"{u.scheme}://{u.netloc}{u.path}", param)


def dedupe(findings: list[FindingOut]) -> list[FindingOut]:
    best: dict[tuple, FindingOut] = {}
    for f in findings:
        k = _key(f)
        cur = best.get(k)
        if cur is None:
            best[k] = f
            continue
        if STATUS_RANK[f.status] > STATUS_RANK[cur.status]:
            f.evidence = (f.evidence or []) + (cur.evidence or [])
            best[k] = f
        else:
            cur.evidence = (cur.evidence or []) + (f.evidence or [])
    return list(best.values())

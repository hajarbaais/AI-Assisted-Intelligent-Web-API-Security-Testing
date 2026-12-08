"""Evidence store (Member A, Sprint 3).

Every verified finding must be reproducible, so we keep the raw proof: the HTTP
request and response (secrets already masked by _common.evidence), plus any note
(timing numbers, OAST hit, browser result). Stored as plain files in a local
folder (git-ignored) with a JSON index; the finding keeps a pointer, not the bytes.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


class EvidenceStore:
    def __init__(self, base_dir: str | Path, engagement: str | int = "lab"):
        self.dir = Path(base_dir) / str(engagement)
        self.dir.mkdir(parents=True, exist_ok=True)

    def save(self, finding_key: str, evidence: list[dict], meta: dict | None = None) -> dict:
        """Write the evidence of one finding; return an index entry {id, path, files, meta}."""
        fid = hashlib.sha256(finding_key.encode()).hexdigest()[:16]
        folder = self.dir / fid
        folder.mkdir(exist_ok=True)
        files = []
        for i, ev in enumerate(evidence):
            name = f"{i:02d}_{_slug(ev.get('note', 'evidence'))}.http"
            (folder / name).write_text(
                f"# {ev.get('note', '')}\n\n=== REQUEST ===\n{ev.get('request', '')}\n\n"
                f"=== RESPONSE ===\n{ev.get('response', '')}\n", encoding="utf-8")
            files.append(name)
        entry = {"id": fid, "key": finding_key, "path": str(folder), "files": files,
                 "meta": meta or {}, "saved_at": datetime.now(timezone.utc).isoformat()}
        (folder / "index.json").write_text(json.dumps(entry, indent=1), encoding="utf-8")
        return entry


def _slug(s: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in s)[:40].strip("-") or "evidence"

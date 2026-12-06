"""Live event log. Workers write rows; the WebSocket endpoint streams new rows.

A table instead of Redis pub/sub: works the same with SQLite (dev) and
PostgreSQL (compose), survives restarts, and doubles as history.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from warden.models import Event


def emit(session: Session, engagement_id: int, type_: str, message: str,
         level: str = "info", **data) -> Event:
    ev = Event(engagement_id=engagement_id, type=type_, level=level, message=message, data=data)
    session.add(ev)
    session.commit()
    return ev


def iso(dt: datetime | None) -> str | None:
    """ISO string with timezone (SQLite returns naive datetimes; they are UTC)."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def event_dict(ev: Event) -> dict:
    return {"id": ev.id, "type": ev.type, "level": ev.level, "message": ev.message,
            "data": ev.data, "created_at": iso(ev.created_at)}

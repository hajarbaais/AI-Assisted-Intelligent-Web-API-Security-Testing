"""Live log over WebSocket: streams new rows of the events table."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

from warden.db import SessionLocal
from warden.events import event_dict
from warden.models import Event

router = APIRouter()


@router.websocket("/api/ws/engagements/{eid}")
async def live_events(ws: WebSocket, eid: int, after: int = 0):
    await ws.accept()
    last = after
    try:
        while True:
            with SessionLocal() as s:
                rows = list(s.scalars(select(Event).where(Event.engagement_id == eid, Event.id > last)
                                      .order_by(Event.id).limit(200)))
            for ev in rows:
                await ws.send_json(event_dict(ev))
                last = ev.id
            await asyncio.sleep(0.5 if rows else 1.0)
    except (WebSocketDisconnect, RuntimeError):
        return

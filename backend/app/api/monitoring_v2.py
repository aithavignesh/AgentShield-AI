"""Live Security Monitoring REST, Server-Sent Events (SSE), and WebSocket APIs."""

import asyncio
import json
from typing import Optional

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models import SecurityEvent, User
from app.monitoring.event_bus import live_event_bus

router = APIRouter(prefix="/api/v2/monitor", tags=["Live Security Monitor"])


def _serialize_event(ev: SecurityEvent) -> dict:
    return {
        "id": ev.id,
        "event_category": ev.event_category,
        "event_type": ev.event_type,
        "severity": ev.severity,
        "agent_id": ev.agent_id,
        "source_type": ev.source_type,
        "action_code": ev.action_code,
        "decision": ev.decision,
        "title": ev.title,
        "summary": ev.summary,
        "metadata": ev.metadata_json,
        "created_at": ev.created_at.isoformat() if ev.created_at else None,
    }


@router.get("/events")
def list_security_events(
    event_category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    limit: int = Query(default=60, ge=1, le=200),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    query = db.query(SecurityEvent)
    if event_category:
        query = query.filter(SecurityEvent.event_category == event_category)
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if decision:
        query = query.filter(SecurityEvent.decision == decision)

    total = query.count()
    items = (
        query.order_by(SecurityEvent.created_at.desc())
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "items": [_serialize_event(e) for e in items],
    }


@router.get("/stream")
async def stream_security_events(
    _current_user: User = Depends(get_current_user),
):
    """Server-Sent Events (SSE) stream of live Content Monitoring and Runtime Action events."""
    queue = live_event_bus.subscribe()

    async def event_generator():
        try:
            yield f"data: {json.dumps({'type': 'connected', 'message': 'Live monitor stream active'})}\n\n"
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {json.dumps(event)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            live_event_bus.unsubscribe(queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@router.websocket("/ws")
async def websocket_security_events(websocket: WebSocket):
    """WebSocket stream for real-time security monitoring updates."""
    await websocket.accept()
    queue = live_event_bus.subscribe()
    try:
        while True:
            event = await queue.get()
            await websocket.send_json(event)
    except WebSocketDisconnect:
        pass
    finally:
        live_event_bus.unsubscribe(queue)

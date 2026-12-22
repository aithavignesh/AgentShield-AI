"""Live Security Monitoring REST, Server-Sent Events (SSE), and WebSocket APIs."""

import asyncio
import json
from typing import Optional

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import authenticate_token_string, get_current_user, require_tenant_id
from app.database.session import get_db
from app.models import SecurityEvent, User
from app.monitoring.event_bus import live_event_bus

router = APIRouter(prefix="/api/v2/monitor", tags=["Live Security Monitor"])


def _serialize_event(ev: SecurityEvent) -> dict:
    return {
        "id": ev.id,
        "organization_id": ev.organization_id,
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
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    query = db.query(SecurityEvent).filter(SecurityEvent.organization_id == tenant_id)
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
    current_user: User = Depends(get_current_user),
):
    """Server-Sent Events (SSE) stream scoped strictly to the caller's active tenant."""
    tenant_id = require_tenant_id(current_user)
    queue = live_event_bus.subscribe()

    async def event_generator():
        try:
            yield f"data: {json.dumps({'type': 'connected', 'organization_id': tenant_id, 'message': 'Live monitor stream active'})}\n\n"
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    if event.get("organization_id") == tenant_id:
                        yield f"data: {json.dumps(event)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            live_event_bus.unsubscribe(queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@router.websocket("/ws")
async def websocket_security_events(
    websocket: WebSocket,
    token: Optional[str] = Query(default=None),
    org_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    """Authenticated WebSocket stream delivering live events strictly for the verified tenant."""
    auth_header = websocket.headers.get("authorization")
    raw_token = token or (
        auth_header.split(" ", 1)[1].strip()
        if auth_header and auth_header.lower().startswith("bearer ")
        else ""
    )
    user = authenticate_token_string(db, raw_token, requested_org_id=org_id)
    tenant_id = user.active_organization_id if user else None
    db.close()

    if not user or not tenant_id:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    queue = live_event_bus.subscribe()
    try:
        while True:
            event = await queue.get()
            if event.get("organization_id") == tenant_id:
                await websocket.send_json(event)
    except WebSocketDisconnect:
        pass
    finally:
        live_event_bus.unsubscribe(queue)

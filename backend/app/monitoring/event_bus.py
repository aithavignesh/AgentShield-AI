"""Real-time security monitoring event bus (SSE/WebSocket) and SecurityEvent persistence."""

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from sqlalchemy.orm import Session

from app.models.gateway_v2 import SecurityEvent


class LiveEventBus:
    """In-process pub/sub broadcaster for real-time SSE and WebSocket consumers."""

    def __init__(self) -> None:
        self._subscribers: Set[asyncio.Queue] = set()

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    def publish_nowait(self, payload: Dict[str, Any]) -> None:
        dead: List[asyncio.Queue] = []
        for q in list(self._subscribers):
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                try:
                    q.get_nowait()
                    q.put_nowait(payload)
                except Exception:
                    dead.append(q)
            except Exception:
                dead.append(q)
        for q in dead:
            self._subscribers.discard(q)


live_event_bus = LiveEventBus()


class MonitoringService:
    """Persists SecurityEvent records and pushes live updates to connected dashboards."""

    @staticmethod
    def emit(
        db: Session,
        *,
        event_category: str,
        event_type: str,
        severity: str,
        source_type: str,
        title: str,
        summary: str,
        agent_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        action_code: Optional[str] = None,
        decision: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SecurityEvent:
        resolved_org_id = organization_id
        if resolved_org_id is None and agent_id:
            from app.models.gateway_v2 import ExternalAgent

            ag = db.query(ExternalAgent.organization_id).filter(ExternalAgent.id == agent_id).first()
            if ag:
                resolved_org_id = ag[0]

        ev = SecurityEvent(
            organization_id=resolved_org_id,
            event_category=event_category,
            event_type=event_type,
            severity=severity,
            agent_id=agent_id,
            source_type=source_type,
            action_code=action_code,
            decision=decision,
            title=title[:255],
            summary=summary,
            metadata_json=metadata or {},
        )
        db.add(ev)
        db.flush()

        payload = {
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
            "created_at": (
                ev.created_at.isoformat()
                if ev.created_at
                else datetime.now(timezone.utc).isoformat()
            ),
        }
        live_event_bus.publish_nowait(payload)
        return ev

    @classmethod
    def check_repeated_attacks(
        cls,
        db: Session,
        *,
        agent_id: Optional[str],
        threshold: int = 3,
        window_minutes: int = 10,
    ) -> Optional[SecurityEvent]:
        """Emit a THREAT_ALERT if repeated blocked actions occur in a short window."""
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
        query = db.query(SecurityEvent).filter(
            SecurityEvent.decision == "BLOCK",
            SecurityEvent.created_at >= cutoff,
        )
        if agent_id:
            query = query.filter(SecurityEvent.agent_id == agent_id)
        blocked_count = query.count()
        if blocked_count >= threshold:
            return cls.emit(
                db,
                event_category="THREAT_ALERT",
                event_type="REPEATED_ATTACK_ATTEMPT",
                severity="CRITICAL",
                source_type="GATEWAY",
                agent_id=agent_id,
                decision="BLOCK",
                title=f"Repeated Attack Pattern Detected ({blocked_count} blocks)",
                summary=(
                    f"{blocked_count} blocked security events detected within the last "
                    f"{window_minutes} minutes"
                    + (f" for agent {agent_id}." if agent_id else ".")
                ),
                metadata={"blocked_count": blocked_count, "window_minutes": window_minutes},
            )
        return None

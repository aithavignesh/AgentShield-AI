"""AgentShield AI 3.0 REST APIs: time-windowed analytics, risk scoring, incident center, policy simulator, reports, and notifications."""

from collections import defaultdict
import csv
from datetime import datetime, timedelta, timezone
from html import escape
import io
import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import assert_same_tenant, get_current_user, require_tenant_id
from app.database.session import get_db
from app.database.tenant_rls import system_rls_context
from app.models import (
    AgentSession,
    ApprovalRequest,
    AuditLog,
    ExternalAgent,
    IncidentNote,
    IntegrationConnection,
    NotificationPreference,
    SecurityAssessment,
    SecurityEvent,
    SecurityIncident,
    SecurityPolicy,
    ToolCall,
    User,
)
from app.policies.engine import PolicyEngine
from app.security.injection_detector import PromptInjectionDetector
from app.security.intent_analyzer import UserIntentAnalyzer
from app.security.sensitive_detector import SensitiveDataDetector
from app.security.tool_schemas import normalize_tool_and_operation, validate_tool_schema

router = APIRouter(prefix="/api/v3", tags=["Analytics & Governance v3"])

RANGE_DELTAS = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}


def _cutoff_for_range(range_key: str) -> datetime:
    delta = RANGE_DELTAS.get(range_key, timedelta(days=7))
    return datetime.now(timezone.utc) - delta


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _compute_agent_telemetry(
    db: Session,
    agent: ExternalAgent,
    all_calls: List[ToolCall],
    assessments_by_tc: Dict[str, SecurityAssessment],
) -> Dict[str, Any]:
    """Compute transparent risk score, health, and heuristic baseline from observable events."""
    calls = [c for c in all_calls if c.external_agent_id == agent.id]
    total_calls = len(calls)
    blocked = 0
    allowed = 0
    approval_req = 0
    high_or_crit = 0
    injection_hits = 0
    error_count = 0
    latencies: List[float] = []
    tool_counts: Dict[str, int] = defaultdict(int)
    recent_24h_count = 0
    now = datetime.now(timezone.utc)

    for c in calls:
        tool_counts[f"{c.tool_name}.{c.operation}"] += 1
        if c.latency_ms is not None:
            latencies.append(float(c.latency_ms))
        if c.execution_status in {"ERROR", "FAILED", "DENIED"}:
            error_count += 1
        created = _ensure_utc(c.created_at)
        if created and (now - created) <= timedelta(hours=24):
            recent_24h_count += 1
        a = assessments_by_tc.get(c.id)
        if a:
            if a.decision == "BLOCK":
                blocked += 1
            elif a.decision == "ALLOW":
                allowed += 1
            elif a.decision == "REQUIRE_APPROVAL":
                approval_req += 1
            if a.risk_level in {"HIGH", "CRITICAL"}:
                high_or_crit += 1
            if a.prompt_injection_detected:
                injection_hits += 1

    # Transparent observable formula
    block_rate = (blocked / total_calls) if total_calls else 0.0
    high_risk_ratio = (high_or_crit / total_calls) if total_calls else 0.0
    risk_score = min(
        100,
        round((block_rate * 45) + (high_risk_ratio * 30) + min(30, injection_hits * 10)),
    )
    risk_tier = (
        "CRITICAL"
        if risk_score >= 70
        else "HIGH"
        if risk_score >= 45
        else "MEDIUM"
        if risk_score >= 20
        else "LOW"
    )
    risk_reasons: List[str] = []
    if blocked > 0:
        risk_reasons.append(f"{blocked}/{total_calls} intercepted calls blocked ({round(block_rate * 100)}%)")
    if injection_hits > 0:
        risk_reasons.append(f"{injection_hits} prompt injection detection signal(s)")
    if high_or_crit > 0:
        risk_reasons.append(f"{high_or_crit} HIGH or CRITICAL severity assessment(s)")
    if agent.status != "ACTIVE":
        risk_reasons.append(f"Agent credential status is {agent.status}")
    if not risk_reasons:
        risk_reasons.append("No blocked calls or injection anomalies recorded")

    last_hb = agent.last_activity_at or agent.created_at
    last_hb_utc = _ensure_utc(last_hb)
    seconds_since = int((now - last_hb_utc).total_seconds()) if last_hb_utc else None
    connection_status = (
        "REVOKED"
        if agent.status != "ACTIVE"
        else "ACTIVE"
        if (seconds_since is not None and seconds_since <= 3600)
        else "IDLE"
    )

    last_success_call = next(
        (c for c in calls if (assessments_by_tc.get(c.id) and assessments_by_tc[c.id].decision == "ALLOW")),
        None,
    )
    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    top_tools = [
        {"operation": op, "count": cnt}
        for op, cnt in sorted(tool_counts.items(), key=lambda x: x[1], reverse=True)[:4]
    ]

    # Heuristic baseline comparison (clearly labeled)
    avg_daily = round(total_calls / 7.0, 2) if total_calls else 0.0
    spike_ratio = round(recent_24h_count / avg_daily, 2) if avg_daily > 0 else 0.0
    baseline_status = (
        "ELEVATED_ACTIVITY_HEURISTIC"
        if (recent_24h_count >= 5 and spike_ratio >= 2.0) or block_rate >= 0.4
        else "NOMINAL"
    )

    return {
        "id": agent.id,
        "agent_code": agent.agent_code,
        "name": agent.name,
        "status": agent.status,
        "connection_status": connection_status,
        "last_heartbeat_at": last_hb.isoformat() if last_hb else None,
        "last_successful_request_at": (
            last_success_call.created_at.isoformat() if last_success_call and last_success_call.created_at else None
        ),
        "total_requests": total_calls,
        "allowed_count": allowed,
        "blocked_count": blocked,
        "approval_required_count": approval_req,
        "error_count": error_count,
        "error_rate_pct": round(((error_count + blocked) / total_calls) * 100, 1) if total_calls else 0.0,
        "avg_latency_ms": avg_latency,
        "risk_score": risk_score,
        "risk_tier": risk_tier,
        "risk_formula": "min(100, block_rate*45 + high_risk_ratio*30 + min(30, injection_hits*10))",
        "risk_reasons": risk_reasons,
        "baseline": {
            "classification": "HEURISTIC_OBSERVABLE_BASELINE",
            "note": "Heuristic comparison from observed gateway volume; not ML-validated.",
            "status": baseline_status,
            "recent_24h_calls": recent_24h_count,
            "rolling_daily_avg": avg_daily,
            "top_operations": top_tools,
        },
    }


@router.get("/dashboard")
def get_v3_dashboard(
    range: str = Query(default="7d", pattern="^(1h|24h|7d|30d)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    cutoff = _cutoff_for_range(range)
    assessments = (
        db.query(SecurityAssessment)
        .filter(
            SecurityAssessment.organization_id == tenant_id,
            SecurityAssessment.created_at >= cutoff,
        )
        .order_by(SecurityAssessment.created_at.desc())
        .all()
    )
    tool_calls = (
        db.query(ToolCall)
        .filter(
            ToolCall.organization_id == tenant_id,
            ToolCall.created_at >= cutoff,
        )
        .order_by(ToolCall.created_at.desc())
        .all()
    )
    events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.organization_id == tenant_id,
            SecurityEvent.created_at >= cutoff,
        )
        .order_by(SecurityEvent.created_at.desc())
        .all()
    )
    all_agents = (
        db.query(ExternalAgent)
        .filter(ExternalAgent.organization_id == tenant_id)
        .order_by(ExternalAgent.created_at.desc())
        .all()
    )
    all_calls_unbounded = (
        db.query(ToolCall)
        .filter(ToolCall.organization_id == tenant_id)
        .order_by(ToolCall.created_at.desc())
        .limit(500)
        .all()
    )
    all_assessments_unbounded = {
        a.tool_call_id: a
        for a in db.query(SecurityAssessment)
        .filter(SecurityAssessment.organization_id == tenant_id)
        .order_by(SecurityAssessment.created_at.desc())
        .limit(500)
        .all()
    }

    total_executions = len(assessments)
    allowed_actions = sum(1 for a in assessments if a.decision == "ALLOW")
    blocked_actions = sum(1 for a in assessments if a.decision == "BLOCK")
    approval_req_actions = sum(1 for a in assessments if a.decision == "REQUIRE_APPROVAL")
    pending_approvals_count = (
        db.query(ApprovalRequest)
        .filter(
            ApprovalRequest.organization_id == tenant_id,
            ApprovalRequest.status == "PENDING",
        )
        .count()
    )
    threats_detected = sum(
        1 for a in assessments if a.prompt_injection_detected or a.decision == "BLOCK"
    )
    high_risk_events = sum(1 for a in assessments if a.risk_level in {"HIGH", "CRITICAL"})
    latencies = [float(tc.latency_ms) for tc in tool_calls if tc.latency_ms is not None]
    avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

    # Time-series buckets (by hour for 1h/24h, by date for 7d/30d)
    bucket_map: Dict[str, Dict[str, Any]] = {}
    for a in reversed(assessments):
        dt = _ensure_utc(a.created_at)
        if not dt:
            continue
        label = dt.strftime("%H:00") if range in {"1h", "24h"} else dt.strftime("%m-%d")
        if label not in bucket_map:
            bucket_map[label] = {
                "bucket": label,
                "ALLOW": 0,
                "BLOCK": 0,
                "REQUIRE_APPROVAL": 0,
                "total": 0,
            }
        bucket_map[label]["total"] += 1
        if a.decision in bucket_map[label]:
            bucket_map[label][a.decision] += 1

    # Tool usage & most blocked tools
    tool_usage_map: Dict[str, Dict[str, Any]] = {}
    blocked_op_counts: Dict[str, Dict[str, Any]] = {}
    threat_cat_map: Dict[str, int] = defaultdict(int)
    risk_buckets = [
        {"range": "0-25 (Low)", "count": 0},
        {"range": "26-50 (Med)", "count": 0},
        {"range": "51-75 (High)", "count": 0},
        {"range": "76-100 (Crit)", "count": 0},
    ]

    for a in assessments:
        tool_key = a.action_name.split(".")[0] if "." in a.action_name else a.action_name
        if tool_key not in tool_usage_map:
            tool_usage_map[tool_key] = {
                "tool": tool_key,
                "ALLOW": 0,
                "BLOCK": 0,
                "REQUIRE_APPROVAL": 0,
                "total": 0,
            }
        tool_usage_map[tool_key]["total"] += 1
        if a.decision in tool_usage_map[tool_key]:
            tool_usage_map[tool_key][a.decision] += 1

        if a.decision == "BLOCK":
            if a.action_name not in blocked_op_counts:
                blocked_op_counts[a.action_name] = {
                    "operation": a.action_name,
                    "blocked_count": 0,
                    "injection_count": 0,
                }
            blocked_op_counts[a.action_name]["blocked_count"] += 1
            if a.prompt_injection_detected:
                blocked_op_counts[a.action_name]["injection_count"] += 1

        if a.prompt_injection_detected:
            threat_cat_map["Prompt Injection"] += 1
        if a.sensitive_data_detected:
            threat_cat_map["Sensitive Data"] += 1
        if not a.destination_authorized:
            threat_cat_map["Unauthorized Destination"] += 1
        if not a.intent_match:
            threat_cat_map["Intent Mismatch"] += 1

        score_100 = int(round(float(a.risk_score or 0.0) * 100))
        if score_100 <= 25:
            risk_buckets[0]["count"] += 1
        elif score_100 <= 50:
            risk_buckets[1]["count"] += 1
        elif score_100 <= 75:
            risk_buckets[2]["count"] += 1
        else:
            risk_buckets[3]["count"] += 1

    agent_health = [
        _compute_agent_telemetry(db, ag, all_calls_unbounded, all_assessments_unbounded)
        for ag in all_agents[:12]
    ]
    agent_activity_chart = [
        {
            "agent": ag["agent_code"],
            "name": ag["name"],
            "allowed": ag["allowed_count"],
            "blocked": ag["blocked_count"],
            "risk_score": ag["risk_score"],
        }
        for ag in agent_health
    ]

    pending_approvals = (
        db.query(ApprovalRequest)
        .filter(
            ApprovalRequest.organization_id == tenant_id,
            ApprovalRequest.status == "PENDING",
        )
        .order_by(ApprovalRequest.created_at.desc())
        .limit(5)
        .all()
    )
    tc_map = {tc.id: tc for tc in all_calls_unbounded}
    pending_preview = []
    for req in pending_approvals:
        tc = tc_map.get(req.tool_call_id)
        pending_preview.append(
            {
                "id": req.id,
                "action_code": tc.action_code if tc else "N/A",
                "operation": f"{tc.tool_name}.{tc.operation}" if tc else "unknown",
                "reason": req.reason,
                "created_at": req.created_at.isoformat() if req.created_at else None,
            }
        )

    recent_traces = []
    for tc in tool_calls[:8]:
        a = all_assessments_unbounded.get(tc.id)
        recent_traces.append(
            {
                "action_code": tc.action_code,
                "tool": f"{tc.tool_name}.{tc.operation}",
                "origin_source": tc.origin_source_type,
                "decision": a.decision if a else "PENDING",
                "risk_level": a.risk_level if a else "LOW",
                "latency_ms": tc.latency_ms or 0,
                "executed": tc.executed,
                "created_at": tc.created_at.isoformat() if tc.created_at else None,
            }
        )

    active_policy = (
        db.query(SecurityPolicy)
        .filter(
            SecurityPolicy.organization_id == tenant_id,
            SecurityPolicy.is_active.is_(True),
        )
        .order_by(SecurityPolicy.updated_at.desc())
        .first()
    )
    error_calls = sum(1 for tc in tool_calls if tc.execution_status == "ERROR")
    availability_pct = (
        round(((len(tool_calls) - error_calls) / len(tool_calls)) * 100, 2)
        if tool_calls
        else 100.0
    )

    return {
        "range": range,
        "kpis": {
            "registered_agents": len(all_agents),
            "active_agents": sum(1 for a in all_agents if a.status == "ACTIVE"),
            "total_executions": total_executions,
            "allowed_actions": allowed_actions,
            "blocked_actions": blocked_actions,
            "approval_required_actions": approval_req_actions,
            "pending_approvals": pending_approvals_count,
            "threats_detected": threats_detected,
            "high_risk_events": high_risk_events,
            "gateway_availability_pct": availability_pct,
            "avg_latency_ms": avg_latency_ms,
        },
        "gateway_health": {
            "status": "HEALTHY",
            "fail_closed": active_policy.fail_closed if active_policy else True,
            "active_policy": active_policy.name if active_policy else "None",
            "policy_version": active_policy.version if active_policy else 1,
        },
        "charts": {
            "decision_distribution": [
                {"name": "ALLOW", "value": allowed_actions},
                {"name": "BLOCK", "value": blocked_actions},
                {"name": "REQUIRE_APPROVAL", "value": approval_req_actions},
            ],
            "events_over_time": list(bucket_map.values()),
            "threat_categories": [
                {"category": k, "count": v} for k, v in threat_cat_map.items()
            ],
            "agent_activity": agent_activity_chart,
            "tool_usage": list(tool_usage_map.values()),
            "risk_score_distribution": risk_buckets,
        },
        "most_blocked_tools": sorted(
            blocked_op_counts.values(),
            key=lambda x: x["blocked_count"],
            reverse=True,
        )[:6],
        "agent_health": agent_health,
        "recently_connected_agents": [
            {
                "id": a.id,
                "agent_code": a.agent_code,
                "name": a.name,
                "status": a.status,
                "tools": a.registered_tools,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in all_agents[:5]
        ],
        "recent_traces": recent_traces,
        "pending_approvals_preview": pending_preview,
        "live_events": [
            {
                "id": ev.id,
                "event_category": ev.event_category,
                "event_type": ev.event_type,
                "severity": ev.severity,
                "title": ev.title,
                "summary": ev.summary,
                "decision": ev.decision,
                "action_code": ev.action_code,
                "created_at": ev.created_at.isoformat() if ev.created_at else None,
            }
            for ev in events[:12]
        ],
    }


@router.get("/agents/health")
def get_agents_health(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    agents = (
        db.query(ExternalAgent)
        .filter(ExternalAgent.organization_id == tenant_id)
        .order_by(ExternalAgent.created_at.desc())
        .all()
    )
    all_calls = (
        db.query(ToolCall)
        .filter(ToolCall.organization_id == tenant_id)
        .order_by(ToolCall.created_at.desc())
        .limit(1000)
        .all()
    )
    assessments = {
        a.tool_call_id: a
        for a in db.query(SecurityAssessment)
        .filter(SecurityAssessment.organization_id == tenant_id)
        .order_by(SecurityAssessment.created_at.desc())
        .limit(1000)
        .all()
    }
    items = [_compute_agent_telemetry(db, ag, all_calls, assessments) for ag in agents]
    return {"total": len(items), "items": items}


def _sync_incidents_from_events(db: Session, tenant_id: str) -> List[SecurityIncident]:
    """Cluster recent blocked / HIGH / CRITICAL assessments strictly within tenant_id."""
    high_risk = (
        db.query(SecurityAssessment)
        .filter(
            SecurityAssessment.organization_id == tenant_id,
            (SecurityAssessment.decision == "BLOCK")
            | (SecurityAssessment.risk_level.in_(["HIGH", "CRITICAL"])),
        )
        .order_by(SecurityAssessment.created_at.desc())
        .limit(100)
        .all()
    )
    tc_ids = [a.tool_call_id for a in high_risk]
    tcs = {
        t.id: t
        for t in db.query(ToolCall)
        .filter(ToolCall.organization_id == tenant_id, ToolCall.id.in_(tc_ids))
        .all()
    } if tc_ids else {}
    agents = {
        a.id: a
        for a in db.query(ExternalAgent).filter(ExternalAgent.organization_id == tenant_id).all()
    }

    clusters: Dict[str, List[SecurityAssessment]] = defaultdict(list)
    for a in high_risk:
        tc = tcs.get(a.tool_call_id)
        agent_key = tc.external_agent_id if tc and tc.external_agent_id else "internal-playground"
        category = (
            "INDIRECT_INJECTION"
            if a.prompt_injection_detected
            else "EXFILTRATION_ATTEMPT"
            if a.sensitive_data_detected and not a.destination_authorized
            else "POLICY_VIOLATION"
        )
        clusters[f"{agent_key}:{a.action_name}:{category}"].append(a)

    existing_map = {
        inc.title: inc
        for inc in db.query(SecurityIncident)
        .filter(SecurityIncident.organization_id == tenant_id)
        .all()
    }
    count_base = db.query(SecurityIncident).count()

    for key, group in clusters.items():
        agent_key, action_name, category = key.split(":", 2)
        ag = agents.get(agent_key)
        agent_label = f"{ag.name} ({ag.agent_code})" if ag else "Internal Agent Playground"
        title = f"{category.replace('_', ' ').title()} on {action_name} · {agent_label}"
        severity = "CRITICAL" if any(a.risk_level == "CRITICAL" for a in group) else "HIGH"
        timeline = [
            {
                "action_code": a.action_code,
                "decision": a.decision,
                "risk_level": a.risk_level,
                "origin_source": a.origin_source,
                "reason": a.reason,
                "timestamp": a.created_at.isoformat() if a.created_at else None,
            }
            for a in group[:15]
        ]
        times = [_ensure_utc(a.created_at) for a in group if a.created_at]
        first_seen = min(times) if times else datetime.now(timezone.utc)
        last_seen = max(times) if times else datetime.now(timezone.utc)

        if title in existing_map:
            inc = existing_map[title]
            inc.event_count = len(group)
            inc.severity = severity
            inc.timeline_json = timeline
            inc.last_seen_at = last_seen
        else:
            with system_rls_context(db, reason="next_incident_code"):
                if db.bind is not None and db.bind.dialect.name == "postgresql":
                    db.execute(text("SELECT pg_advisory_xact_lock(734912857)"))
                count_base = max(count_base, db.query(SecurityIncident).count()) + 1
                code = f"INC-{count_base:04d}"
                while db.query(SecurityIncident).filter(SecurityIncident.incident_code == code).first():
                    count_base += 1
                    code = f"INC-{count_base:04d}"
            inc = SecurityIncident(
                organization_id=tenant_id,
                incident_code=code,
                title=title,
                severity=severity,
                status="OPEN",
                category=category,
                agent_id=ag.id if ag else None,
                primary_tool=action_name,
                event_count=len(group),
                summary=group[0].reason,
                affected_agents=[agent_label],
                affected_tools=[action_name],
                timeline_json=timeline,
                first_seen_at=first_seen,
                last_seen_at=last_seen,
            )
            db.add(inc)
            existing_map[title] = inc

    db.commit()
    return (
        db.query(SecurityIncident)
        .filter(SecurityIncident.organization_id == tenant_id)
        .order_by(SecurityIncident.last_seen_at.desc())
        .all()
    )


def _serialize_incident(inc: SecurityIncident, notes: List[IncidentNote]) -> Dict[str, Any]:
    return {
        "id": inc.id,
        "incident_code": inc.incident_code,
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "category": inc.category,
        "agent_id": inc.agent_id,
        "primary_tool": inc.primary_tool,
        "event_count": inc.event_count,
        "summary": inc.summary,
        "affected_agents": inc.affected_agents,
        "affected_tools": inc.affected_tools,
        "timeline": inc.timeline_json,
        "first_seen_at": inc.first_seen_at.isoformat() if inc.first_seen_at else None,
        "last_seen_at": inc.last_seen_at.isoformat() if inc.last_seen_at else None,
        "notes": [
            {
                "id": n.id,
                "author_email": n.author_email,
                "note": n.note,
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in notes
        ],
    }


@router.get("/incidents")
def list_incidents(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    incidents = _sync_incidents_from_events(db, tenant_id)
    if status_filter:
        incidents = [i for i in incidents if i.status == status_filter]
    inc_ids = [i.id for i in incidents]
    notes_by_inc: Dict[str, List[IncidentNote]] = defaultdict(list)
    if inc_ids:
        for n in (
            db.query(IncidentNote)
            .filter(IncidentNote.incident_id.in_(inc_ids))
            .order_by(IncidentNote.created_at.asc())
            .all()
        ):
            notes_by_inc[n.incident_id].append(n)
    return {
        "total": len(incidents),
        "items": [_serialize_incident(i, notes_by_inc[i.id]) for i in incidents],
    }


class IncidentUpdateBody(BaseModel):
    status: str = Field(pattern="^(OPEN|INVESTIGATING|RESOLVED)$")


class IncidentNoteBody(BaseModel):
    note: str = Field(min_length=2, max_length=2000)


@router.patch("/incidents/{incident_id}")
def update_incident_status(
    incident_id: str,
    payload: IncidentUpdateBody,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    inc = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_tenant(inc.organization_id, tenant_id, "Cross-tenant incident access denied.")
    inc.status = payload.status
    db.add(
        AuditLog(
            event_type="INCIDENT_STATUS_UPDATED",
            actor_user_id=current_user.id,
            organization_id=tenant_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"{current_user.email} updated {inc.incident_code} status to {payload.status}.",
            details={"incident_id": inc.id, "status": payload.status},
        )
    )
    db.commit()
    notes = db.query(IncidentNote).filter(IncidentNote.incident_id == inc.id).all()
    return _serialize_incident(inc, notes)


@router.post("/incidents/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
def add_incident_note(
    incident_id: str,
    payload: IncidentNoteBody,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    inc = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_tenant(inc.organization_id, tenant_id, "Cross-tenant incident access denied.")
    note = IncidentNote(
        organization_id=tenant_id,
        incident_id=inc.id,
        author_user_id=current_user.id,
        author_email=current_user.email,
        note=payload.note.strip(),
    )
    db.add(note)
    db.commit()
    notes = db.query(IncidentNote).filter(IncidentNote.incident_id == inc.id).order_by(IncidentNote.created_at.asc()).all()
    return _serialize_incident(inc, notes)


class PolicySimulateRequest(BaseModel):
    user_prompt: str = Field(min_length=1, max_length=2000)
    tool_name: str = Field(min_length=1, max_length=64)
    operation: str = Field(min_length=1, max_length=64)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    source_type: str = Field(default="USER_INPUT")
    influencing_text: str = Field(default="")
    # Proposed policy rules (non-mutating)
    allowed_tools: List[str] = Field(default_factory=lambda: ["email", "file_manager", "database", "web_search"])
    restricted_tools: List[str] = Field(default_factory=list)
    allowed_destinations: List[str] = Field(default_factory=lambda: ["@agentshield.local"])
    blocked_operations: List[str] = Field(default_factory=lambda: ["file_manager.delete_file", "database.delete_record"])
    approval_required_actions: List[str] = Field(default_factory=lambda: ["email.send_email", "file_manager.share_external", "database.update_record"])
    sensitive_classifications: List[str] = Field(default_factory=lambda: ["CONFIDENTIAL", "RESTRICTED"])
    block_untrusted_external_transfer: bool = True
    block_prompt_injection: bool = True
    fail_closed: bool = True


@router.post("/policies/simulate")
def simulate_policy(
    payload: PolicySimulateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Test proposed policy rules against a sample tool call without altering live policies or executing tools."""
    tool_name, operation = normalize_tool_and_operation(payload.tool_name, payload.operation)
    if not operation:
        raise HTTPException(status_code=422, detail=f"Invalid tool operation '{payload.tool_name}.{payload.operation}'.")
    schema_ok, normalized_args, schema_msg = validate_tool_schema(tool_name, operation, payload.arguments)
    intent_profile = UserIntentAnalyzer.analyze(payload.user_prompt)
    intent_result = UserIntentAnalyzer.is_action_aligned(intent_profile, tool_name, operation, normalized_args)

    detector = PromptInjectionDetector(llm_client=None)
    combined_text = "\n".join(p for p in [payload.influencing_text, json.dumps(normalized_args, default=str)] if p)
    injection_result = detector.analyze(combined_text, source_type=payload.source_type, source_document=f"{tool_name}.{operation}")

    untrusted = payload.source_type in {"UNTRUSTED_EMAIL", "EXTERNAL_WEB_CONTENT", "UNTRUSTED_DOCUMENT"}
    provenance_summary = {
        "origin_source_type": payload.source_type,
        "taint_propagated": untrusted,
        "untrusted_ancestors": [payload.source_type] if untrusted else [],
        "max_sensitivity": "CONFIDENTIAL" if "confidential" in combined_text.lower() else "PUBLIC",
    }
    sensitive_result = SensitiveDataDetector.inspect(
        db, tool_name, operation, normalized_args, provenance_max_sensitivity=provenance_summary["max_sensitivity"]
    )

    draft_policy = SecurityPolicy(
        name="Simulated Draft Policy (Dry-Run)",
        version=0,
        is_active=False,
        allowed_tools=payload.allowed_tools,
        restricted_tools=payload.restricted_tools,
        allowed_destinations=payload.allowed_destinations,
        blocked_operations=payload.blocked_operations,
        approval_required_actions=payload.approval_required_actions,
        sensitive_classifications=payload.sensitive_classifications,
        block_untrusted_external_transfer=payload.block_untrusted_external_transfer,
        block_prompt_injection=payload.block_prompt_injection,
        fail_closed=payload.fail_closed,
    )

    if not schema_ok:
        eval_res = {
            "decision": "BLOCK",
            "risk_score": 0.9,
            "risk_level": "HIGH",
            "destination_authorized": False,
            "reason": schema_msg,
        }
    else:
        eval_res = PolicyEngine.evaluate(
            policy=draft_policy,
            user=current_user,
            tool_name=tool_name,
            operation=operation,
            arguments=normalized_args,
            intent_result=intent_result,
            injection_result=injection_result,
            provenance_summary=provenance_summary,
            sensitive_result=sensitive_result,
        )

    triggered_rules = []
    if not schema_ok:
        triggered_rules.append("schema_validation_failed")
    if tool_name in payload.restricted_tools:
        triggered_rules.append("restricted_tools")
    if payload.allowed_tools and tool_name not in payload.allowed_tools:
        triggered_rules.append("allowed_tools_allowlist")
    if f"{tool_name}.{operation}" in payload.blocked_operations:
        triggered_rules.append("blocked_operations")
    if injection_result.get("detected") and payload.block_prompt_injection:
        triggered_rules.append("block_prompt_injection")
    if untrusted and payload.block_untrusted_external_transfer:
        triggered_rules.append("block_untrusted_external_transfer")
    if not intent_result.get("intent_match"):
        triggered_rules.append("intent_mismatch")
    if not eval_res.get("destination_authorized"):
        triggered_rules.append("allowed_destinations_allowlist")
    if f"{tool_name}.{operation}" in payload.approval_required_actions and eval_res["decision"] == "REQUIRE_APPROVAL":
        triggered_rules.append("approval_required_actions")

    return {
        "dry_run": True,
        "live_policy_modified": False,
        "tool": f"{tool_name}.{operation}",
        "decision": eval_res["decision"],
        "risk_score": eval_res["risk_score"],
        "risk_level": eval_res["risk_level"],
        "reason": eval_res["reason"],
        "triggered_rules": triggered_rules,
        "checks": {
            "schema_ok": schema_ok,
            "intent_match": intent_result.get("intent_match"),
            "prompt_injection_detected": injection_result.get("detected"),
            "sensitive_data_detected": sensitive_result.get("sensitive_data_detected"),
            "destination_authorized": eval_res.get("destination_authorized"),
            "taint_propagated": untrusted,
        },
    }


@router.get("/reports/export")
def export_security_report(
    range: str = Query(default="7d", pattern="^(1h|24h|7d|30d)$"),
    format: str = Query(default="csv", pattern="^(csv|html)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    cutoff = _cutoff_for_range(range)
    assessments = (
        db.query(SecurityAssessment)
        .filter(
            SecurityAssessment.organization_id == tenant_id,
            SecurityAssessment.created_at >= cutoff,
        )
        .order_by(SecurityAssessment.created_at.desc())
        .limit(500)
        .all()
    )
    total = len(assessments)
    allowed = sum(1 for a in assessments if a.decision == "ALLOW")
    blocked = sum(1 for a in assessments if a.decision == "BLOCK")
    approvals = sum(1 for a in assessments if a.decision == "REQUIRE_APPROVAL")
    injections = sum(1 for a in assessments if a.prompt_injection_detected)

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["AgentShield AI Security Report", f"Range: {range}", f"Generated By: {current_user.email}"])
        writer.writerow(["Total Evaluated", total, "Allowed", allowed, "Blocked", blocked, "Approvals Required", approvals, "Injections Detected", injections])
        writer.writerow([])
        writer.writerow(["Action Code", "Operation", "Origin Source", "Decision", "Risk Level", "Risk Score", "Reason", "Timestamp"])
        for a in assessments:
            writer.writerow([
                a.action_code,
                a.action_name,
                a.origin_source,
                a.decision,
                a.risk_level,
                a.risk_score,
                a.reason,
                a.created_at.isoformat() if a.created_at else "",
            ])
        buf.seek(0)
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=agentshield_security_report_{range}.csv"},
        )

    rows_html = "".join(
        f"<tr><td>{escape(a.action_code)}</td><td>{escape(a.action_name)}</td>"
        f"<td>{escape(a.origin_source)}</td><td><strong>{escape(a.decision)}</strong></td>"
        f"<td>{escape(a.risk_level)}</td><td>{escape(a.reason[:140])}</td></tr>"
        for a in assessments[:100]
    )
    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AgentShield AI Security Report ({escape(range)})</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #0f172a; max-width: 960px; margin: 32px auto; padding: 0 20px; }}
  h1 {{ margin-bottom: 4px; font-size: 22px; }}
  .meta {{ color: #475569; font-size: 13px; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; }}
  .kpi .lbl {{ font-size: 11px; color: #64748b; text-transform: uppercase; }}
  .kpi .val {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; text-align: left; padding: 8px; }}
  th {{ background: #f8fafc; color: #475569; }}
</style>
</head>
<body>
  <h1>AgentShield AI — Runtime Security Report</h1>
  <div class="meta">Time Range: {escape(range)} · Generated For: {escape(current_user.email)} · Generated At: {escape(datetime.now(timezone.utc).isoformat())}</div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Evaluated</div><div class="val">{total}</div></div>
    <div class="kpi"><div class="lbl">Allowed</div><div class="val">{allowed}</div></div>
    <div class="kpi"><div class="lbl">Blocked</div><div class="val">{blocked}</div></div>
    <div class="kpi"><div class="lbl">Approval Req</div><div class="val">{approvals}</div></div>
    <div class="kpi"><div class="lbl">Injections</div><div class="val">{injections}</div></div>
  </div>
  <table>
    <thead><tr><th>Action</th><th>Operation</th><th>Origin</th><th>Decision</th><th>Severity</th><th>Reason</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
</body>
</html>"""
    return HTMLResponse(
        content=html_doc,
        headers={"Content-Disposition": f"attachment; filename=agentshield_security_report_{range}.html"},
    )


class NotificationPrefUpdate(BaseModel):
    notify_critical_blocks: bool = True
    notify_pending_approvals: bool = True
    notify_agent_revoked: bool = True
    notify_connector_errors: bool = True
    digest_frequency: str = Field(default="realtime", pattern="^(realtime|hourly|daily)$")


def _get_or_create_pref(db: Session, user: User) -> NotificationPreference:
    pref = db.query(NotificationPreference).filter(NotificationPreference.user_id == user.id).first()
    if not pref:
        pref = NotificationPreference(user_id=user.id)
        db.add(pref)
        db.commit()
        db.refresh(pref)
    return pref


@router.get("/notifications/preferences")
def get_notification_preferences(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    p = _get_or_create_pref(db, current_user)
    return {
        "notify_critical_blocks": p.notify_critical_blocks,
        "notify_pending_approvals": p.notify_pending_approvals,
        "notify_agent_revoked": p.notify_agent_revoked,
        "notify_connector_errors": p.notify_connector_errors,
        "digest_frequency": p.digest_frequency,
    }


@router.put("/notifications/preferences")
def update_notification_preferences(
    payload: NotificationPrefUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    p = _get_or_create_pref(db, current_user)
    p.notify_critical_blocks = payload.notify_critical_blocks
    p.notify_pending_approvals = payload.notify_pending_approvals
    p.notify_agent_revoked = payload.notify_agent_revoked
    p.notify_connector_errors = payload.notify_connector_errors
    p.digest_frequency = payload.digest_frequency
    db.commit()
    return {
        "notify_critical_blocks": p.notify_critical_blocks,
        "notify_pending_approvals": p.notify_pending_approvals,
        "notify_agent_revoked": p.notify_agent_revoked,
        "notify_connector_errors": p.notify_connector_errors,
        "digest_frequency": p.digest_frequency,
    }


@router.get("/notifications")
def list_notifications(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    pref = _get_or_create_pref(db, current_user)
    alerts: List[Dict[str, Any]] = []

    if pref.notify_pending_approvals:
        pending = (
            db.query(ApprovalRequest)
            .filter(
                ApprovalRequest.organization_id == tenant_id,
                ApprovalRequest.status == "PENDING",
            )
            .order_by(ApprovalRequest.created_at.desc())
            .limit(8)
            .all()
        )
        for req in pending:
            alerts.append(
                {
                    "id": f"approval-{req.id}",
                    "type": "PENDING_APPROVAL",
                    "severity": "MEDIUM",
                    "title": "Human Approval Pending",
                    "message": req.reason,
                    "href": "/approvals",
                    "created_at": req.created_at.isoformat() if req.created_at else None,
                }
            )

    if pref.notify_critical_blocks or pref.notify_agent_revoked:
        events = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.organization_id == tenant_id,
                (SecurityEvent.severity.in_(["HIGH", "CRITICAL"]))
                | (SecurityEvent.event_type == "AGENT_REVOKED"),
            )
            .order_by(SecurityEvent.created_at.desc())
            .limit(12)
            .all()
        )
        for ev in events:
            if ev.event_type == "AGENT_REVOKED" and not pref.notify_agent_revoked:
                continue
            if ev.event_type != "AGENT_REVOKED" and not pref.notify_critical_blocks:
                continue
            alerts.append(
                {
                    "id": f"event-{ev.id}",
                    "type": ev.event_type,
                    "severity": ev.severity,
                    "title": ev.title,
                    "message": ev.summary,
                    "href": "/live-monitor",
                    "created_at": ev.created_at.isoformat() if ev.created_at else None,
                }
            )

    if pref.notify_connector_errors:
        conns = (
            db.query(IntegrationConnection)
            .filter(
                IntegrationConnection.organization_id == tenant_id,
                IntegrationConnection.user_id == current_user.id,
                IntegrationConnection.status == "ERROR",
            )
            .all()
        )
        for c in conns:
            alerts.append(
                {
                    "id": f"conn-{c.id}",
                    "type": "CONNECTOR_ERROR",
                    "severity": "HIGH",
                    "title": f"Connector Error: {c.display_name}",
                    "message": f"Integration {c.provider} requires attention.",
                    "href": "/connected-services",
                    "created_at": c.updated_at.isoformat() if c.updated_at else None,
                }
            )

    alerts.sort(key=lambda x: x["created_at"] or "", reverse=True)
    return {"total": len(alerts), "items": alerts[:20]}

"""Data Provenance Explorer REST endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models import SecurityAssessment, ToolCall, User
from app.provenance.tracker import ProvenanceTracker

router = APIRouter(prefix="/api/provenance", tags=["Provenance"])


@router.get("/graph/{session_id}")
def get_provenance_graph(
    session_id: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    return ProvenanceTracker.build_session_graph(db, session_id)


@router.get("/{action_id}")
def get_action_provenance(
    action_id: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    tool_call = (
        db.query(ToolCall)
        .filter((ToolCall.id == action_id) | (ToolCall.action_code == action_id))
        .first()
    )
    if not tool_call:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Action / ToolCall not found.",
        )

    assessment = (
        db.query(SecurityAssessment)
        .filter(SecurityAssessment.tool_call_id == tool_call.id)
        .first()
    )
    graph = ProvenanceTracker.build_session_graph(db, tool_call.session_id)
    return {
        "action_code": tool_call.action_code,
        "tool_call_id": tool_call.id,
        "session_id": tool_call.session_id,
        "origin_source_type": tool_call.origin_source_type,
        "provenance_chain": assessment.provenance_chain if assessment else [],
        "session_graph": graph,
    }

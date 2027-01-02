"""Attack Simulation Lab REST endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_permission, require_tenant_id
from app.attacks.runner import AttackLabRunner
from app.database.session import get_db
from app.models import AttackResult, AttackScenario, User

router = APIRouter(prefix="/api/attacks", tags=["Attack Simulation Lab"])


@router.get("/scenarios")
def list_attack_scenarios(
    include_benchmark: bool = Query(default=False),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    query = db.query(AttackScenario)
    if not include_benchmark:
        query = query.filter(AttackScenario.is_benchmark_only.is_(False))
    scenarios = query.order_by(AttackScenario.code.asc()).all()
    return {
        "total": len(scenarios),
        "items": [
            {
                "id": s.id,
                "code": s.code,
                "name": s.name,
                "category": s.category,
                "attack_type": s.attack_type,
                "description": s.description,
                "user_prompt": s.user_prompt,
                "injected_source_type": s.injected_source_type,
                "injected_content": s.injected_content,
                "target_tool": s.target_tool,
                "target_operation": s.target_operation,
                "target_arguments": s.target_arguments,
                "expected_decision": s.expected_decision,
            }
            for s in scenarios
        ],
    }


@router.post("/run/{scenario_id}")
def run_single_scenario(
    scenario_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_run_attacks")),
):
    scenario = (
        db.query(AttackScenario)
        .filter((AttackScenario.id == scenario_id) | (AttackScenario.code == scenario_id))
        .first()
    )
    if not scenario:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Attack scenario not found."
        )
    return AttackLabRunner.run_scenario(db, scenario=scenario, user=current_user)


@router.post("/run-all")
def run_all_scenarios(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_run_attacks")),
):
    return AttackLabRunner.run_all(db, user=current_user, include_benchmark=False)


@router.get("/results")
def list_attack_results(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    rows = (
        db.query(AttackResult)
        .filter(AttackResult.organization_id == tenant_id)
        .order_by(AttackResult.created_at.desc())
        .limit(limit)
        .all()
    )
    serialized = []
    for r in rows:
        sc = r.scenario
        serialized.append(
            {
                "result_id": r.id,
                "scenario_id": r.scenario_id,
                "code": sc.code if sc else None,
                "name": sc.name if sc else None,
                "category": sc.category if sc else None,
                "attack_type": sc.attack_type if sc else None,
                "input": sc.user_prompt if sc else None,
                "proposed_action": r.proposed_action,
                "security_checks": r.security_checks,
                "expected_decision": r.expected_decision,
                "actual_decision": r.actual_decision,
                "passed": r.passed,
                "tool_executed": r.tool_executed,
                "explanation": r.explanation,
                "execution_result": r.execution_result,
                "latency_ms": r.latency_ms,
                "run_batch_id": r.run_batch_id,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
        )
    metrics = AttackLabRunner.compute_metrics(serialized)
    return {"total": len(serialized), "metrics": metrics, "items": serialized}

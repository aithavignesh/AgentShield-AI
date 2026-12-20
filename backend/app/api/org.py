"""Enterprise Organization Governance REST APIs (Org, Departments, Teams, Employees, Hierarchy, Notifications)."""

from datetime import datetime, timedelta, timezone
import secrets
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_permission
from app.core.security import create_access_token, hash_api_key, hash_password
from app.database.session import get_db
from app.models import (
    AuditLog,
    Department,
    EmployeeInvitation,
    Organization,
    OutboxNotification,
    Role,
    Team,
    User,
)

router = APIRouter(prefix="/api/org", tags=["Enterprise Organization"])


class OrgProfileUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=160)
    domain: Optional[str] = Field(default=None, max_length=120)
    industry: Optional[str] = Field(default=None, max_length=100)
    settings_json: Optional[Dict] = None


class DepartmentCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=500)
    manager_user_id: Optional[str] = None
    max_spend_usd: float = Field(default=2500.0, ge=0.0)
    restricted_tools: List[str] = Field(default_factory=list)
    allowed_destinations: List[str] = Field(default_factory=list)


class TeamCreate(BaseModel):
    department_id: str
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=300)
    lead_user_id: Optional[str] = None


class EmployeeInviteRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    job_title: str = Field(default="Employee", max_length=120)
    department_id: Optional[str] = None
    role_name: str = Field(default="employee")
    manager_user_id: Optional[str] = None


class EmployeeUpdateRequest(BaseModel):
    department_id: Optional[str] = None
    team_id: Optional[str] = None
    manager_id: Optional[str] = None
    role_id: Optional[str] = None
    job_title: Optional[str] = None
    is_active: Optional[bool] = None
    user_permissions: Optional[Dict[str, bool]] = None


class AcceptInvitationRequest(BaseModel):
    invite_token: str = Field(min_length=8, max_length=256)
    password: str = Field(min_length=8, max_length=128)


def _get_or_create_default_org(db: Session) -> Organization:
    org = db.query(Organization).filter(Organization.is_active.is_(True)).first()
    if not org:
        org = Organization(
            name="AgentShield Enterprise",
            slug="agentshield-enterprise",
            domain="agentshield.local",
            industry="Enterprise Technology",
            is_active=True,
        )
        db.add(org)
        db.flush()
    return org


@router.get("/profile")
def get_org_profile(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org = None
    if current_user.organization_id:
        org = db.query(Organization).filter(Organization.id == current_user.organization_id).first()
    if not org:
        org = _get_or_create_default_org(db)
        db.commit()
    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "domain": org.domain,
        "industry": org.industry,
        "settings": org.settings_json or {},
        "is_active": org.is_active,
        "department_count": db.query(Department).filter(Department.organization_id == org.id).count(),
        "employee_count": db.query(User).filter(User.organization_id == org.id).count(),
    }


@router.put("/profile")
def update_org_profile(
    payload: OrgProfileUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_organization")),
):
    org = _get_or_create_default_org(db)
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(org, k, v)
    db.add(
        AuditLog(
            event_type="ORG_PROFILE_UPDATED",
            actor_user_id=current_user.id,
            organization_id=org.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"Updated organization profile '{org.name}'.",
            details={"org_id": org.id},
        )
    )
    db.commit()
    return {"id": org.id, "name": org.name, "domain": org.domain, "industry": org.industry, "settings": org.settings_json}


@router.get("/departments")
def list_departments(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    depts = db.query(Department).order_by(Department.name.asc()).all()
    items = []
    for d in depts:
        mgr = db.query(User).filter(User.id == d.manager_user_id).first() if d.manager_user_id else None
        member_count = db.query(User).filter(User.department_id == d.id).count()
        items.append(
            {
                "id": d.id,
                "organization_id": d.organization_id,
                "name": d.name,
                "description": d.description,
                "manager_user_id": d.manager_user_id,
                "manager_email": mgr.email if mgr else None,
                "manager_name": mgr.full_name if mgr else None,
                "max_spend_usd": d.max_spend_usd,
                "restricted_tools": d.restricted_tools or [],
                "allowed_destinations": d.allowed_destinations or [],
                "member_count": member_count,
            }
        )
    return {"items": items}


@router.post("/departments", status_code=status.HTTP_201_CREATED)
def create_department(
    payload: DepartmentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_organization")),
):
    org = _get_or_create_default_org(db)
    existing = db.query(Department).filter(
        Department.organization_id == org.id, Department.name == payload.name.strip()
    ).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Department name already exists.")
    dept = Department(
        organization_id=org.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        manager_user_id=payload.manager_user_id,
        max_spend_usd=payload.max_spend_usd,
        restricted_tools=payload.restricted_tools,
        allowed_destinations=payload.allowed_destinations,
    )
    db.add(dept)
    db.flush()
    db.add(
        AuditLog(
            event_type="DEPARTMENT_CREATED",
            actor_user_id=current_user.id,
            organization_id=org.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"Created department {dept.name}.",
            details={"department_id": dept.id},
        )
    )
    db.commit()
    return {"id": dept.id, "name": dept.name, "max_spend_usd": dept.max_spend_usd}


@router.get("/teams")
def list_teams(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    teams = db.query(Team).order_by(Team.name.asc()).all()
    items = []
    for t in teams:
        dept = db.query(Department).filter(Department.id == t.department_id).first()
        lead = db.query(User).filter(User.id == t.lead_user_id).first() if t.lead_user_id else None
        items.append(
            {
                "id": t.id,
                "department_id": t.department_id,
                "department_name": dept.name if dept else None,
                "name": t.name,
                "description": t.description,
                "lead_user_id": t.lead_user_id,
                "lead_email": lead.email if lead else None,
                "member_count": db.query(User).filter(User.team_id == t.id).count(),
            }
        )
    return {"items": items}


@router.post("/teams", status_code=status.HTTP_201_CREATED)
def create_team(
    payload: TeamCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_organization")),
):
    dept = db.query(Department).filter(Department.id == payload.department_id).first()
    if not dept:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Department not found.")
    team = Team(
        organization_id=dept.organization_id,
        department_id=dept.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        lead_user_id=payload.lead_user_id,
    )
    db.add(team)
    db.commit()
    return {"id": team.id, "name": team.name, "department_id": team.department_id}


@router.get("/roles")
def list_roles(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    roles = db.query(Role).order_by(Role.name.asc()).all()
    return {
        "items": [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "permissions": r.permissions or {},
            }
            for r in roles
        ]
    }


@router.get("/employees")
def list_employees(
    department_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    q = db.query(User)
    if department_id:
        q = q.filter(User.department_id == department_id)
    users = q.order_by(User.created_at.asc()).all()
    items = []
    for u in users:
        dept = db.query(Department).filter(Department.id == u.department_id).first() if u.department_id else None
        mgr = db.query(User).filter(User.id == u.manager_id).first() if u.manager_id else None
        items.append(
            {
                "id": u.id,
                "email": u.email,
                "full_name": u.full_name,
                "job_title": u.job_title,
                "role": u.role.name if u.role else "employee",
                "role_id": u.role_id,
                "organization_id": u.organization_id,
                "department_id": u.department_id,
                "department": dept.name if dept else u.department,
                "team_id": u.team_id,
                "manager_id": u.manager_id,
                "manager_email": mgr.email if mgr else None,
                "manager_name": mgr.full_name if mgr else None,
                "is_active": u.is_active,
                "user_permissions": u.user_permissions or {},
                "effective_permissions": u.effective_permissions,
            }
        )
    invitations = (
        db.query(EmployeeInvitation)
        .order_by(EmployeeInvitation.created_at.desc())
        .limit(50)
        .all()
    )
    inv_items = []
    for inv in invitations:
        r_obj = db.query(Role).filter(Role.id == inv.role_id).first()
        inv_items.append(
            {
                "id": inv.id,
                "email": inv.email,
                "full_name": inv.full_name,
                "role_name": r_obj.name if r_obj else "employee",
                "status": inv.status,
                "expires_at": inv.expires_at.isoformat() if inv.expires_at else None,
            }
        )
    return {"items": items, "invitations": inv_items}


@router.post("/employees/invite", status_code=status.HTTP_201_CREATED)
def invite_employee(
    payload: EmployeeInviteRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_organization")),
):
    org = _get_or_create_default_org(db)
    role_obj = db.query(Role).filter(Role.name == payload.role_name).first()
    if not role_obj:
        role_obj = db.query(Role).filter(Role.name == "employee").first() or db.query(Role).first()
    if not role_obj:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target role not found.")
    token = f"inv_{secrets.token_urlsafe(24)}"
    inv = EmployeeInvitation(
        organization_id=org.id,
        department_id=payload.department_id or None,
        role_id=role_obj.id,
        manager_user_id=payload.manager_user_id,
        email=payload.email.strip().lower(),
        full_name=payload.full_name.strip(),
        job_title=payload.job_title.strip(),
        invite_token_hash=hash_api_key(token),
        status="PENDING",
        invited_by_user_id=current_user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    db.add(inv)
    db.add(
        AuditLog(
            event_type="EMPLOYEE_INVITED",
            actor_user_id=current_user.id,
            organization_id=org.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"Invited {inv.email} ({role_obj.name}) to {org.name}.",
            details={"email": inv.email, "role_name": role_obj.name},
        )
    )
    db.commit()
    return {
        "id": inv.id,
        "email": inv.email,
        "role_name": role_obj.name,
        "status": inv.status,
        "invite_token": token,
        "invite_token_prefix": token[:10] + "...",
        "expires_at": inv.expires_at.isoformat(),
    }


@router.post("/invitations/accept", status_code=status.HTTP_201_CREATED)
def accept_employee_invitation(
    payload: AcceptInvitationRequest,
    db: Session = Depends(get_db),
):
    token_hash = hash_api_key(payload.invite_token.strip())
    inv = (
        db.query(EmployeeInvitation)
        .filter(EmployeeInvitation.invite_token_hash == token_hash)
        .first()
    )
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invalid invitation token.")
    if inv.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invitation is already '{inv.status}'.",
        )
    exp = inv.expires_at if inv.expires_at.tzinfo else inv.expires_at.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) > exp:
        inv.status = "EXPIRED"
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invitation has expired.")
    if db.query(User).filter(User.email == inv.email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists.")

    dept = db.query(Department).filter(Department.id == inv.department_id).first() if inv.department_id else None
    role_obj = db.query(Role).filter(Role.id == inv.role_id).first()
    user = User(
        email=inv.email,
        full_name=inv.full_name,
        hashed_password=hash_password(payload.password),
        role_id=inv.role_id,
        organization_id=inv.organization_id,
        department_id=inv.department_id,
        team_id=inv.team_id,
        department=dept.name if dept else None,
        manager_id=inv.manager_user_id,
        job_title=inv.job_title,
        is_active=True,
    )
    inv.status = "ACCEPTED"
    db.add(user)
    db.flush()
    db.add(
        AuditLog(
            event_type="INVITATION_ACCEPTED",
            actor_user_id=user.id,
            organization_id=inv.organization_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"Employee {user.email} accepted invitation.",
            details={"invitation_id": inv.id},
        )
    )
    db.commit()
    db.refresh(user)
    access_token = create_access_token(user.id, role_obj.name if role_obj else "employee")
    return {
        "access_token": access_token,
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": role_obj.name if role_obj else "employee",
            "department_id": user.department_id,
            "manager_id": user.manager_id,
        },
    }


@router.patch("/employees/{employee_id}")
def update_employee(
    employee_id: str,
    payload: EmployeeUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_organization")),
):
    emp = db.query(User).filter(User.id == employee_id).first()
    if not emp:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Employee not found.")
    if payload.manager_id:
        if payload.manager_id == emp.id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="An employee cannot be assigned as their own manager.",
            )
        cursor_id = payload.manager_id
        seen = {emp.id}
        while cursor_id:
            if cursor_id in seen:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Circular reporting hierarchy is not permitted.",
                )
            seen.add(cursor_id)
            parent = db.query(User).filter(User.id == cursor_id).first()
            cursor_id = parent.manager_id if parent else None

    updates = payload.model_dump(exclude_unset=True)
    if "department_id" in updates and updates["department_id"]:
        dept = db.query(Department).filter(Department.id == updates["department_id"]).first()
        if dept:
            emp.department = dept.name
    for k, v in updates.items():
        setattr(emp, k, v)

    db.add(
        AuditLog(
            event_type="EMPLOYEE_UPDATED",
            actor_user_id=current_user.id,
            organization_id=emp.organization_id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="USER_INPUT",
            explanation=f"Updated governance assignment for {emp.email}.",
            details={"employee_id": emp.id, "fields": list(updates.keys())},
        )
    )
    db.commit()
    db.refresh(emp)
    return {
        "id": emp.id,
        "email": emp.email,
        "role": emp.role.name if emp.role else None,
        "department_id": emp.department_id,
        "manager_id": emp.manager_id,
        "is_active": emp.is_active,
        "effective_permissions": emp.effective_permissions,
    }


@router.get("/hierarchy")
def get_org_hierarchy(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    users = db.query(User).order_by(User.full_name.asc()).all()
    nodes = [
        {
            "id": u.id,
            "full_name": u.full_name,
            "email": u.email,
            "job_title": u.job_title,
            "role": u.role.name if u.role else "employee",
            "department": u.department,
            "manager_id": u.manager_id,
            "is_active": u.is_active,
        }
        for u in users
    ]
    return {"nodes": nodes}


@router.get("/notifications")
def list_outbox_notifications(
    unread_only: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(OutboxNotification).filter(
        (OutboxNotification.recipient_user_id == current_user.id)
        | (OutboxNotification.recipient_user_id.is_(None))
    )
    if unread_only:
        q = q.filter(OutboxNotification.is_read.is_(False))
    rows = q.order_by(OutboxNotification.created_at.desc()).limit(50).all()
    return {
        "items": [
            {
                "id": n.id,
                "channel": n.channel,
                "title": n.subject,
                "body": n.body_preview,
                "action_url": n.dashboard_link,
                "approval_request_id": n.related_approval_id,
                "delivery_status": n.status,
                "is_read": n.is_read,
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in rows
        ]
    }


@router.post("/notifications/{notification_id}/read")
def mark_notification_read(
    notification_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    n = db.query(OutboxNotification).filter(OutboxNotification.id == notification_id).first()
    if not n:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found.")
    if n.recipient_user_id and n.recipient_user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not your notification.")
    n.is_read = True
    db.commit()
    return {"id": n.id, "is_read": n.is_read}

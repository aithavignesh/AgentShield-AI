"""Multi-Tenant Enterprise Organization Governance REST APIs (Orgs, Onboarding, Switching, Depts, Teams, Employees, Notifications)."""

from datetime import datetime, timedelta, timezone
import secrets
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import _issue_user_session_tokens, _to_user_response
from app.api.deps import (
    assert_same_tenant,
    get_current_user,
    require_permission,
    require_tenant_id,
    resolve_tenant_context,
)
from app.core.security import create_access_token, hash_api_key, hash_password
from app.database.session import get_db
from app.database.tenant_rls import set_session_tenant_context, system_rls_context
from app.models import (
    AuditLog,
    Department,
    EmployeeInvitation,
    Organization,
    OrganizationMembership,
    OutboxNotification,
    Role,
    Team,
    User,
    UserSession,
)
from app.services.tenant import (
    ensure_membership,
    list_user_organizations,
    provision_organization,
)

router = APIRouter(prefix="/api/org", tags=["Enterprise Organization"])


class OrganizationCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    domain: str = Field(default="enterprise.local", min_length=3, max_length=120)
    industry: str = Field(default="Enterprise AI Security", max_length=100)


class OrganizationSwitchRequest(BaseModel):
    organization_id: str = Field(min_length=1, max_length=64)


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


def _is_org_member(db: Session, user_id: str, tenant_id: str) -> bool:
    mem = (
        db.query(OrganizationMembership)
        .filter(
            OrganizationMembership.organization_id == tenant_id,
            OrganizationMembership.user_id == user_id,
            OrganizationMembership.is_active.is_(True),
        )
        .first()
    )
    if mem is not None:
        return True
    u = db.query(User).filter(User.id == user_id, User.organization_id == tenant_id).first()
    return u is not None


def _get_org_members_rows(db: Session, tenant_id: str):
    """Return list of (User, Optional[OrganizationMembership]) strictly within tenant_id."""
    memberships = (
        db.query(OrganizationMembership)
        .filter(OrganizationMembership.organization_id == tenant_id)
        .all()
    )
    mem_by_uid = {m.user_id: m for m in memberships}
    member_uids = set(mem_by_uid.keys())

    users_in_org = (
        db.query(User)
        .filter((User.organization_id == tenant_id) | (User.id.in_(member_uids) if member_uids else False))
        .order_by(User.created_at.asc())
        .all()
    )
    return [(u, mem_by_uid.get(u.id)) for u in users_in_org]


@router.get("/my-organizations")
def get_my_organizations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return only organizations where the authenticated user is an active member."""
    return {
        "active_organization_id": current_user.active_organization_id,
        "items": list_user_organizations(db, current_user),
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Onboard a brand-new isolated tenant organization owned by the creator and switch into it."""
    clean_name = payload.name.strip()
    if db.query(Organization).filter(Organization.name == clean_name).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Organization '{clean_name}' already exists.",
        )

    with system_rls_context(db, reason="org_provision"):
        org, _membership, policy = provision_organization(
            db,
            name=clean_name,
            domain=payload.domain,
            industry=payload.industry,
            owner=current_user,
        )
        set_session_tenant_context(db, org.id, bypass=False)
        active_sess: Optional[UserSession] = getattr(current_user, "_active_session", None)
        if active_sess is not None:
            active_sess.organization_id = org.id
        db.add(
            AuditLog(
                event_type="ORGANIZATION_CREATED",
                actor_user_id=current_user.id,
                organization_id=org.id,
                decision="ALLOW",
                risk_level="LOW",
                origin_source="USER_INPUT",
                explanation=f"Created and onboarded isolated organization '{org.name}'.",
                details={"organization_id": org.id, "slug": org.slug, "policy_id": policy.id},
            )
        )
        db.commit()
        db.refresh(org)

    with system_rls_context(db, reason="org_provision_context"):
        resolve_tenant_context(db, current_user, jwt_org_id=org.id)
    set_session_tenant_context(db, org.id, bypass=False)
    active_sess = getattr(current_user, "_active_session", None)
    new_token = create_access_token(
        current_user.id,
        current_user.active_role_name,
        organization_id=org.id,
        session_id=active_sess.id if active_sess else None,
        token_version=int(getattr(current_user, "token_version", 1) or 1),
        reauth_at=active_sess.reauth_at if active_sess else None,
    )
    return {
        "organization": {
            "id": org.id,
            "name": org.name,
            "slug": org.slug,
            "domain": org.domain,
            "industry": org.industry,
            "role": current_user.active_role_name,
        },
        "access_token": new_token,
        "user": _to_user_response(current_user, db).model_dump(),
    }


@router.post("/switch")
def switch_organization(
    payload: OrganizationSwitchRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Switch active tenant context ONLY to an organization where the user holds an active membership."""
    target_id = payload.organization_id.strip()
    org = (
        db.query(Organization)
        .filter(Organization.id == target_id, Organization.is_active.is_(True))
        .first()
    )
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    with system_rls_context(db, reason="org_switch_membership_check"):
        membership = (
            db.query(OrganizationMembership)
            .filter(
                OrganizationMembership.organization_id == org.id,
                OrganizationMembership.user_id == current_user.id,
                OrganizationMembership.is_active.is_(True),
            )
            .first()
        )
    if not membership and current_user.organization_id != org.id:
        db.add(
            AuditLog(
                event_type="CROSS_TENANT_SWITCH_DENIED",
                actor_user_id=current_user.id,
                organization_id=current_user.active_organization_id,
                decision="BLOCK",
                risk_level="HIGH",
                origin_source="USER_INPUT",
                explanation=f"Blocked unauthorized organization switch attempt by {current_user.email} to org {org.id}.",
                details={"target_organization_id": org.id},
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant access denied: you are not an active member of this organization.",
        )

    with system_rls_context(db, reason="org_switch_resolve"):
        resolve_tenant_context(db, current_user, jwt_org_id=org.id)
    set_session_tenant_context(db, org.id, bypass=False)
    active_sess: Optional[UserSession] = getattr(current_user, "_active_session", None)
    if active_sess is not None:
        active_sess.organization_id = org.id
    new_token = create_access_token(
        current_user.id,
        current_user.active_role_name,
        organization_id=org.id,
        session_id=active_sess.id if active_sess else None,
        token_version=int(getattr(current_user, "token_version", 1) or 1),
        reauth_at=active_sess.reauth_at if active_sess else None,
    )
    db.add(
        AuditLog(
            event_type="TENANT_CONTEXT_SWITCHED",
            actor_user_id=current_user.id,
            organization_id=org.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"User {current_user.email} switched active organization context to '{org.name}'.",
            details={"organization_id": org.id},
        )
    )
    db.commit()
    return {
        "active_organization_id": org.id,
        "access_token": new_token,
        "user": _to_user_response(current_user, db).model_dump(),
    }


@router.get("/profile")
def get_org_profile(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    org = db.query(Organization).filter(Organization.id == tenant_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")
    member_count = len(_get_org_members_rows(db, tenant_id))
    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "domain": org.domain,
        "industry": org.industry,
        "settings": org.settings_json or {},
        "is_active": org.is_active,
        "department_count": db.query(Department).filter(Department.organization_id == org.id).count(),
        "employee_count": member_count,
    }


@router.put("/profile")
def update_org_profile(
    payload: OrgProfileUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_organization")),
):
    tenant_id = require_tenant_id(current_user)
    org = db.query(Organization).filter(Organization.id == tenant_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    updates = payload.model_dump(exclude_unset=True)
    if "name" in updates and updates["name"]:
        conflict = (
            db.query(Organization)
            .filter(Organization.name == updates["name"].strip(), Organization.id != org.id)
            .first()
        )
        if conflict:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization name already in use.")
        updates["name"] = updates["name"].strip()

    for k, v in updates.items():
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
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    depts = (
        db.query(Department)
        .filter(Department.organization_id == tenant_id)
        .order_by(Department.name.asc())
        .all()
    )
    member_rows = _get_org_members_rows(db, tenant_id)
    items = []
    for d in depts:
        mgr = db.query(User).filter(User.id == d.manager_user_id).first() if d.manager_user_id else None
        member_count = sum(
            1
            for u, mem in member_rows
            if ((mem.department_id if mem else u.department_id) == d.id)
        )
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
    tenant_id = require_tenant_id(current_user)
    if payload.manager_user_id and not _is_org_member(db, payload.manager_user_id, tenant_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Department manager must belong to your active organization.",
        )

    existing = db.query(Department).filter(
        Department.organization_id == tenant_id, Department.name == payload.name.strip()
    ).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Department name already exists.")
    dept = Department(
        organization_id=tenant_id,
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
            organization_id=tenant_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"Created department {dept.name}.",
            details={"department_id": dept.id},
        )
    )
    db.commit()
    return {"id": dept.id, "organization_id": dept.organization_id, "name": dept.name, "max_spend_usd": dept.max_spend_usd}


@router.get("/teams")
def list_teams(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    teams = (
        db.query(Team)
        .filter(Team.organization_id == tenant_id)
        .order_by(Team.name.asc())
        .all()
    )
    items = []
    for t in teams:
        dept = db.query(Department).filter(Department.id == t.department_id).first()
        lead = db.query(User).filter(User.id == t.lead_user_id).first() if t.lead_user_id else None
        items.append(
            {
                "id": t.id,
                "organization_id": t.organization_id,
                "department_id": t.department_id,
                "department_name": dept.name if dept else None,
                "name": t.name,
                "description": t.description,
                "lead_user_id": t.lead_user_id,
                "lead_email": lead.email if lead else None,
                "member_count": db.query(User).filter(User.organization_id == tenant_id, User.team_id == t.id).count(),
            }
        )
    return {"items": items}


@router.post("/teams", status_code=status.HTTP_201_CREATED)
def create_team(
    payload: TeamCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_organization")),
):
    tenant_id = require_tenant_id(current_user)
    dept = db.query(Department).filter(Department.id == payload.department_id).first()
    if not dept:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Department not found.")
    assert_same_tenant(dept.organization_id, tenant_id, "Cannot create a team under another tenant's department.")
    if payload.lead_user_id and not _is_org_member(db, payload.lead_user_id, tenant_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Team lead must belong to your active organization.",
        )

    team = Team(
        organization_id=tenant_id,
        department_id=dept.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        lead_user_id=payload.lead_user_id,
    )
    db.add(team)
    db.commit()
    return {"id": team.id, "organization_id": team.organization_id, "name": team.name, "department_id": team.department_id}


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
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    member_rows = _get_org_members_rows(db, tenant_id)

    items = []
    for u, mem in member_rows:
        eff_dept_id = mem.department_id if mem else u.department_id
        if department_id and eff_dept_id != department_id:
            continue
        eff_role = mem.role if (mem and mem.role) else u.role
        eff_mgr_id = mem.manager_id if mem else u.manager_id
        eff_perms = dict((eff_role.permissions if eff_role else {}) or {})
        eff_perms.update((mem.user_permissions if mem else u.user_permissions) or {})
        dept = db.query(Department).filter(Department.id == eff_dept_id).first() if eff_dept_id else None
        mgr = db.query(User).filter(User.id == eff_mgr_id).first() if eff_mgr_id else None
        items.append(
            {
                "id": u.id,
                "email": u.email,
                "full_name": u.full_name,
                "job_title": (mem.job_title if mem else None) or u.job_title,
                "role": eff_role.name if eff_role else "employee",
                "role_id": eff_role.id if eff_role else u.role_id,
                "organization_id": tenant_id,
                "department_id": eff_dept_id,
                "department": dept.name if dept else u.department,
                "team_id": mem.team_id if mem else u.team_id,
                "manager_id": eff_mgr_id,
                "manager_email": mgr.email if mgr else None,
                "manager_name": mgr.full_name if mgr else None,
                "is_active": bool(u.is_active and (mem.is_active if mem else True)),
                "user_permissions": (mem.user_permissions if mem else u.user_permissions) or {},
                "effective_permissions": eff_perms,
            }
        )

    invitations = (
        db.query(EmployeeInvitation)
        .filter(EmployeeInvitation.organization_id == tenant_id)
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
    tenant_id = require_tenant_id(current_user)
    org = db.query(Organization).filter(Organization.id == tenant_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    if payload.department_id:
        dept = db.query(Department).filter(Department.id == payload.department_id).first()
        if not dept:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Department not found.")
        assert_same_tenant(dept.organization_id, tenant_id, "Cannot assign an employee to another tenant's department.")
    if payload.manager_user_id and not _is_org_member(db, payload.manager_user_id, tenant_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Assigned manager must belong to your active organization.",
        )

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
        "organization_id": inv.organization_id,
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
    with system_rls_context(db, reason="accept_employee_invitation"):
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
            token_version=1,
        )
        inv.status = "ACCEPTED"
        db.add(user)
        db.flush()
        membership = ensure_membership(
            db,
            organization_id=inv.organization_id,
            user=user,
            role_id=inv.role_id,
            department_id=inv.department_id,
            team_id=inv.team_id,
            manager_id=inv.manager_user_id,
            job_title=inv.job_title,
            is_active=True,
            is_default=True,
        )
        user._active_org_id = inv.organization_id
        user._active_membership = membership
        access_token, refresh_token, _sess = _issue_user_session_tokens(
            db,
            user,
            active_org_id=inv.organization_id,
            reauth_at=datetime.now(timezone.utc),
        )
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
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": role_obj.name if role_obj else "employee",
            "organization_id": inv.organization_id,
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
    tenant_id = require_tenant_id(current_user)
    emp = db.query(User).filter(User.id == employee_id).first()
    if not emp:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Employee not found.")

    mem = (
        db.query(OrganizationMembership)
        .filter(
            OrganizationMembership.organization_id == tenant_id,
            OrganizationMembership.user_id == emp.id,
        )
        .first()
    )
    if not mem and emp.organization_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant access denied: employee belongs to another organization.",
        )

    if payload.department_id:
        dept = db.query(Department).filter(Department.id == payload.department_id).first()
        if not dept:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Department not found.")
        assert_same_tenant(dept.organization_id, tenant_id, "Cannot move employee to another tenant's department.")
    if payload.team_id:
        team = db.query(Team).filter(Team.id == payload.team_id).first()
        if not team:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found.")
        assert_same_tenant(team.organization_id, tenant_id, "Cannot move employee to another tenant's team.")

    if payload.manager_id:
        if payload.manager_id == emp.id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="An employee cannot be assigned as their own manager.",
            )
        if not _is_org_member(db, payload.manager_id, tenant_id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Assigned manager must belong to your active organization.",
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
            parent_mem = (
                db.query(OrganizationMembership)
                .filter(
                    OrganizationMembership.organization_id == tenant_id,
                    OrganizationMembership.user_id == cursor_id,
                )
                .first()
            )
            parent = db.query(User).filter(User.id == cursor_id).first()
            cursor_id = (
                parent_mem.manager_id
                if parent_mem and parent_mem.manager_id
                else (parent.manager_id if parent else None)
            )

    updates = payload.model_dump(exclude_unset=True)
    prev_role_id = mem.role_id if mem else emp.role_id
    prev_active = bool(emp.is_active and (mem.is_active if mem else True))
    prev_perms = dict((mem.user_permissions if mem else emp.user_permissions) or {})

    if "department_id" in updates and updates["department_id"]:
        dept = db.query(Department).filter(Department.id == updates["department_id"]).first()
        if dept and emp.organization_id == tenant_id:
            emp.department = dept.name

    if mem:
        for k, v in updates.items():
            setattr(mem, k, v)
    if emp.organization_id == tenant_id or mem is None:
        for k, v in updates.items():
            setattr(emp, k, v)

    role_changed = "role_id" in updates and updates["role_id"] != prev_role_id
    deactivated = "is_active" in updates and updates["is_active"] is False and prev_active
    perms_changed = "user_permissions" in updates and (updates["user_permissions"] or {}) != prev_perms
    invalidated_sessions = 0
    if role_changed or deactivated or perms_changed:
        now = datetime.now(timezone.utc)
        emp.token_version = int(getattr(emp, "token_version", 1) or 1) + 1
        session_q = db.query(UserSession).filter(
            UserSession.user_id == emp.id,
            UserSession.is_revoked.is_(False),
        )
        if not deactivated:
            session_q = session_q.filter(UserSession.organization_id == tenant_id)
        for sess_row in session_q.all():
            sess_row.is_revoked = True
            sess_row.revoked_at = now
            sess_row.revoked_reason = (
                "EMPLOYEE_DEACTIVATED" if deactivated else "ROLE_OR_PERMISSION_CHANGED"
            )
            invalidated_sessions += 1
        db.add(
            AuditLog(
                event_type=(
                    "SESSION_INVALIDATED_ON_DEACTIVATION"
                    if deactivated
                    else "SESSION_INVALIDATED_ON_ROLE_CHANGE"
                ),
                actor_user_id=current_user.id,
                organization_id=tenant_id,
                decision="ALLOW",
                risk_level="MEDIUM",
                origin_source="SYSTEM_POLICY",
                explanation=(
                    f"Invalidated {invalidated_sessions} active session(s) and bumped token_version "
                    f"for {emp.email} after {'deactivation' if deactivated else 'role/permission update'}."
                ),
                details={
                    "employee_id": emp.id,
                    "invalidated_sessions": invalidated_sessions,
                    "token_version": emp.token_version,
                },
            )
        )

    db.add(
        AuditLog(
            event_type="EMPLOYEE_UPDATED",
            actor_user_id=current_user.id,
            organization_id=tenant_id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="USER_INPUT",
            explanation=f"Updated governance assignment for {emp.email}.",
            details={"employee_id": emp.id, "fields": list(updates.keys()), "invalidated_sessions": invalidated_sessions},
        )
    )
    db.commit()
    db.refresh(emp)
    eff_role = mem.role if (mem and mem.role) else emp.role
    eff_perms = dict((eff_role.permissions if eff_role else {}) or {})
    eff_perms.update((mem.user_permissions if mem else emp.user_permissions) or {})
    return {
        "id": emp.id,
        "email": emp.email,
        "organization_id": tenant_id,
        "role": eff_role.name if eff_role else None,
        "department_id": mem.department_id if mem else emp.department_id,
        "manager_id": mem.manager_id if mem else emp.manager_id,
        "is_active": bool(emp.is_active and (mem.is_active if mem else True)),
        "effective_permissions": eff_perms,
    }


@router.get("/hierarchy")
def get_org_hierarchy(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    member_rows = _get_org_members_rows(db, tenant_id)
    nodes = []
    for u, mem in member_rows:
        eff_role = mem.role if (mem and mem.role) else u.role
        eff_dept_id = mem.department_id if mem else u.department_id
        dept = db.query(Department).filter(Department.id == eff_dept_id).first() if eff_dept_id else None
        nodes.append(
            {
                "id": u.id,
                "full_name": u.full_name,
                "email": u.email,
                "job_title": (mem.job_title if mem else None) or u.job_title,
                "role": eff_role.name if eff_role else "employee",
                "department": dept.name if dept else u.department,
                "manager_id": mem.manager_id if mem else u.manager_id,
                "is_active": bool(u.is_active and (mem.is_active if mem else True)),
            }
        )
    nodes.sort(key=lambda item: item["full_name"].lower())
    return {"nodes": nodes}


@router.get("/notifications")
def list_outbox_notifications(
    unread_only: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    q = db.query(OutboxNotification).filter(
        OutboxNotification.organization_id == tenant_id,
        (OutboxNotification.recipient_user_id == current_user.id)
        | (OutboxNotification.recipient_user_id.is_(None)),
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
    tenant_id = require_tenant_id(current_user)
    n = db.query(OutboxNotification).filter(OutboxNotification.id == notification_id).first()
    if not n:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found.")
    assert_same_tenant(n.organization_id, tenant_id, "Cannot access another organization's notification.")
    if n.recipient_user_id and n.recipient_user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not your notification.")
    n.is_read = True
    db.commit()
    return {"id": n.id, "is_read": n.is_read}

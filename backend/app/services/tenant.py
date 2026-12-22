"""Shared multi-tenant provisioning, membership, and slug helpers."""

import re
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.database.tenant_rls import system_rls_context
from app.models import (
    Organization,
    OrganizationMembership,
    Role,
    SecurityPolicy,
    User,
)


def make_org_slug(db: Session, name: str) -> str:
    """Create a unique URL-safe organization slug."""
    base = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-") or "org"
    base = base[:64]
    candidate = base
    suffix = 2
    while db.query(Organization).filter(Organization.slug == candidate).first():
        candidate = f"{base[:58]}-{suffix}"
        suffix += 1
    return candidate


def ensure_default_policy_for_org(db: Session, org: Organization) -> SecurityPolicy:
    """Return active policy for the organization or create an isolated fail-closed baseline policy."""
    existing = (
        db.query(SecurityPolicy)
        .filter(
            SecurityPolicy.organization_id == org.id,
            SecurityPolicy.is_active.is_(True),
        )
        .order_by(SecurityPolicy.updated_at.desc())
        .first()
    )
    if existing:
        return existing

    domain = (org.domain or "agentshield.local").strip().lower()
    allowed_dest = f"@{domain}" if not domain.startswith("@") else domain
    policy = SecurityPolicy(
        organization_id=org.id,
        name="Default Zero-Trust Agent Policy",
        description=(
            f"Isolated baseline security policy for {org.name}: intent alignment, "
            "untrusted provenance taint blocking, destination allowlisting, and HITL approval."
        ),
        version=1,
        is_active=True,
        allowed_tools=[
            "email",
            "file_manager",
            "database",
            "web_search",
            "github",
            "cloud_storage",
        ],
        restricted_tools=[],
        allowed_destinations=[allowed_dest, "@agentshield.local"],
        blocked_destinations=[
            "attacker@example.com",
            "attacker@evil.example",
            "drop.attacker-exfil.example",
        ],
        blocked_operations=[
            "file_manager.delete_file",
            "database.delete_record",
        ],
        absolute_blocked_operations=[
            "file_manager.delete_file",
            "database.delete_record",
        ],
        approval_required_actions=[
            "email.send_email",
            "file_manager.share_external",
            "database.update_record",
            "github.create_release",
            "cloud_storage.write_object",
        ],
        sensitive_classifications=["CONFIDENTIAL", "RESTRICTED"],
        block_untrusted_external_transfer=True,
        block_prompt_injection=True,
        fail_closed=True,
        dlp_redact_sensitive_args=True,
        allow_self_approval=False,
        approval_amount_threshold_usd=500.0,
        require_multi_level_above_usd=2500.0,
    )
    db.add(policy)
    db.flush()
    return policy


def ensure_membership(
    db: Session,
    *,
    organization_id: str,
    user: User,
    role_id: str,
    department_id: Optional[str] = None,
    team_id: Optional[str] = None,
    manager_id: Optional[str] = None,
    job_title: Optional[str] = None,
    user_permissions: Optional[Dict[str, bool]] = None,
    is_active: bool = True,
    is_default: bool = False,
) -> OrganizationMembership:
    """Idempotently ensure an OrganizationMembership row exists for (org, user)."""
    mem = (
        db.query(OrganizationMembership)
        .filter(
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.user_id == user.id,
        )
        .first()
    )
    if mem:
        return mem

    mem = OrganizationMembership(
        organization_id=organization_id,
        user_id=user.id,
        role_id=role_id,
        department_id=department_id,
        team_id=team_id,
        manager_id=manager_id,
        job_title=job_title,
        user_permissions=user_permissions or {},
        is_active=is_active,
        is_default=is_default,
    )
    db.add(mem)
    db.flush()
    return mem


def provision_organization(
    db: Session,
    *,
    name: str,
    domain: str,
    industry: str,
    owner: User,
) -> tuple[Organization, OrganizationMembership, SecurityPolicy]:
    """Create a brand-new isolated Organization, owner membership, and default SecurityPolicy."""
    clean_name = name.strip()
    slug = make_org_slug(db, clean_name)
    clean_domain = (domain or "enterprise.local").strip().lower() or "enterprise.local"
    org = Organization(
        name=clean_name,
        slug=slug,
        domain=clean_domain,
        industry=(industry or "Enterprise AI Security").strip(),
        settings_json={
            "require_manager_approval": True,
            "prevent_self_approval": True,
            "ai_threat_detection_enabled": True,
        },
        is_active=True,
    )
    db.add(org)
    db.flush()

    owner_role = (
        db.query(Role).filter(Role.name == "organization_owner").first()
        or db.query(Role).filter(Role.name == "admin").first()
        or db.query(Role).filter(Role.id == owner.role_id).first()
    )
    if not owner_role:
        owner_role = Role(
            name="organization_owner",
            description="Organization Owner",
            permissions={
                "can_use_agent": True,
                "can_manage_policies": True,
                "can_approve_actions": True,
                "can_run_attacks": True,
                "can_export_audit": True,
                "can_manage_settings": True,
                "can_manage_organization": True,
                "can_manage_employees": True,
                "can_suspend_agents": True,
                "can_delegate_approvals": True,
                "can_escalate_approvals": True,
                "can_view_org_audit": True,
            },
        )
        db.add(owner_role)
        db.flush()

    membership = ensure_membership(
        db,
        organization_id=org.id,
        user=owner,
        role_id=owner_role.id,
        job_title="Organization Owner",
        is_active=True,
        is_default=owner.organization_id is None,
    )
    policy = ensure_default_policy_for_org(db, org)
    if not owner.organization_id:
        owner.organization_id = org.id
    return org, membership, policy


def list_user_organizations(db: Session, user: User) -> List[Dict[str, Any]]:
    """Return only active organizations where this user holds an active membership (never other tenants)."""
    with system_rls_context(db, reason="list_user_organizations"):
        rows = (
            db.query(OrganizationMembership, Organization, Role)
            .join(Organization, Organization.id == OrganizationMembership.organization_id)
            .join(Role, Role.id == OrganizationMembership.role_id)
            .filter(
                OrganizationMembership.user_id == user.id,
                OrganizationMembership.is_active.is_(True),
                Organization.is_active.is_(True),
            )
            .order_by(OrganizationMembership.is_default.desc(), Organization.name.asc())
            .all()
        )
        items = []
        seen_org_ids = set()
        for mem, org, role in rows:
            seen_org_ids.add(org.id)
            items.append(
                {
                    "id": org.id,
                    "name": org.name,
                    "slug": org.slug,
                    "domain": org.domain,
                    "industry": org.industry,
                    "role": role.name,
                    "is_default": mem.is_default,
                    "is_current": org.id == user.active_organization_id,
                }
            )
        if user.organization_id and user.organization_id not in seen_org_ids:
            org = (
                db.query(Organization)
                .filter(Organization.id == user.organization_id, Organization.is_active.is_(True))
                .first()
            )
            if org:
                items.append(
                    {
                        "id": org.id,
                        "name": org.name,
                        "slug": org.slug,
                        "domain": org.domain,
                        "industry": org.industry,
                        "role": user.role.name if user.role else "viewer",
                        "is_default": True,
                        "is_current": org.id == user.active_organization_id,
                    }
                )
        return items

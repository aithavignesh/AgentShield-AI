"""Real PostgreSQL 16 Integration, Alembic Migration, Non-Bypass Role, Connection Pool, and RLS Enforcement Tests.

Executed automatically against a real PostgreSQL instance whenever AGENTSHIELD_PG_TEST_URL is configured.
"""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import uuid

from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import QueuePool

from app.database.seed import seed_all
from app.database.session import get_db
from app.database.tenant_rls import (
    bind_session_rls_listeners,
    clear_session_tenant_context,
    register_pg_rls_listeners,
    set_session_tenant_context,
    system_rls_context,
)
from app.main import app
from app.models import AuditLog, Base, ExternalAgent, SecurityPolicy

PG_ADMIN_URL = os.environ.get("AGENTSHIELD_PG_TEST_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not PG_ADMIN_URL,
    reason="Set AGENTSHIELD_PG_TEST_URL to run live PostgreSQL 16 RLS integration tests.",
)


def _normalize_pg_url(url: str) -> str:
    if url.startswith("postgres://"):
        return "postgresql+psycopg2://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg2://" + url[len("postgresql://"):]
    return url


@pytest.fixture(scope="module")
def pg_app_runtime():
    """Run Alembic migrations on clean Postgres DB, configure NOBYPASSRLS agentshield_app role, and return engines."""
    admin_url = _normalize_pg_url(PG_ADMIN_URL)
    admin_engine = create_engine(admin_url, pool_pre_ping=True, future=True)

    # Clean public schema before applying complete Alembic history from base -> head
    with admin_engine.begin() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
        conn.execute(text("GRANT ALL ON SCHEMA public TO PUBLIC"))

    backend_dir = Path(__file__).resolve().parent.parent
    alembic_cfg = AlembicConfig(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    prev_db_url = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = admin_url
    from app.core.config import get_settings
    get_settings.cache_clear()
    try:
        alembic_command.upgrade(alembic_cfg, "head")
    finally:
        if prev_db_url is not None:
            os.environ["DATABASE_URL"] = prev_db_url
        else:
            os.environ.pop("DATABASE_URL", None)
        get_settings.cache_clear()

    app_pass = "AgentShieldAppPass123!"
    with admin_engine.begin() as conn:
        conn.execute(
            text(
                f"ALTER ROLE agentshield_app WITH LOGIN PASSWORD '{app_pass}' "
                "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
            )
        )
        conn.execute(text("GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO agentshield_app"))

    from urllib.parse import urlparse, urlunparse

    parsed = urlparse(admin_url)
    host_port = f"{parsed.hostname or '127.0.0.1'}:{parsed.port or 5432}"
    app_url = urlunparse(
        parsed._replace(netloc=f"agentshield_app:{app_pass}@{host_port}")
    )

    app_engine = create_engine(
        app_url,
        poolclass=QueuePool,
        pool_size=4,
        max_overflow=0,
        pool_pre_ping=True,
        future=True,
    )
    register_pg_rls_listeners(app_engine)
    AppSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=app_engine, future=True)
    bind_session_rls_listeners(AppSessionLocal)

    # Seed baseline global roles/scenarios cleanly under authorized system_rls_context
    with AppSessionLocal() as s:
        with system_rls_context(s, reason="pg_test_seed"):
            seed_all(s)
            s.commit()

    def _override_pg_db():
        s = AppSessionLocal()
        s.info["rls_org_id"] = None
        s.info["rls_bypass"] = False
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_pg_db
    try:
        yield {
            "admin_engine": admin_engine,
            "app_engine": app_engine,
            "AppSessionLocal": AppSessionLocal,
            "app_url": app_url,
        }
    finally:
        app.dependency_overrides.clear()
        app_engine.dispose()
        admin_engine.dispose()


def _register_pg_tenant(client: TestClient, *, email: str, org_name: str, domain: str) -> dict:
    res = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": f"Admin {org_name}",
            "password": "PgTenantPass123!",
            "department": "Security Operations",
            "organization_name": org_name,
            "organization_domain": domain,
        },
    )
    assert res.status_code == 201, res.text
    body = res.json()
    return {
        "org_id": body["user"]["organization_id"],
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _register_pg_agent(client: TestClient, headers: dict, name: str) -> dict:
    res = client.post(
        "/api/v2/gateway/register-agent",
        headers=headers,
        json={
            "name": name,
            "registered_tools": ["file_manager", "email"],
            "allowed_operations": ["file_manager.list_files", "email.list_emails"],
        },
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_pg_rls_catalog_role_and_enforcement(pg_app_runtime):
    """Verify real Postgres 16 NOBYPASSRLS role, FORCE RLS catalog, missing/forged/buggy query defense, and pool safety."""
    admin_engine = pg_app_runtime["admin_engine"]
    AppSessionLocal = pg_app_runtime["AppSessionLocal"]
    app_url = pg_app_runtime["app_url"]

    # 1. Verify application DB role cannot bypass RLS & all 26 tenant tables force RLS
    with admin_engine.connect() as conn:
        role_row = conn.execute(
            text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'agentshield_app'")
        ).first()
        assert role_row is not None
        assert role_row[0] is False  # NOSUPERUSER
        assert role_row[1] is False  # NOBYPASSRLS

        protected_tables = [
            "organization_memberships",
            "departments",
            "teams",
            "employee_invitations",
            "external_agents",
            "ai_platform_connections",
            "gateway_replay_nonces",
            "revoked_agent_tokens",
            "integration_connections",
            "security_events",
            "security_policies",
            "agent_sessions",
            "agent_tasks",
            "tool_calls",
            "provenance_records",
            "security_assessments",
            "approval_requests",
            "approval_decisions",
            "audit_logs",
            "attack_results",
            "security_incidents",
            "incident_notes",
            "agent_communication_rules",
            "outbox_notifications",
            "documents",
            "email_messages",
            "database_records",
        ]
        for tbl in protected_tables:
            rls_row = conn.execute(
                text(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                    "WHERE relname = :tbl AND relnamespace = 'public'::regnamespace"
                ),
                {"tbl": tbl},
            ).first()
            assert rls_row is not None, f"Missing table {tbl}"
            assert rls_row[0] is True, f"RLS not enabled on {tbl}"
            assert rls_row[1] is True, f"FORCE RLS not set on {tbl}"

    # 2. Onboard two tenants via FastAPI HTTP API running on non-superuser agentshield_app
    with TestClient(app) as client:
        t_a = _register_pg_tenant(client, email="pga@pga.test", org_name="PG Alpha Corp", domain="pga.test")
        t_b = _register_pg_tenant(client, email="pgb@pgb.test", org_name="PG Beta Corp", domain="pgb.test")
        ag_a = _register_pg_agent(client, t_a["headers"], "PgAgentA")
        ag_b = _register_pg_agent(client, t_b["headers"], "PgAgentB")

        doc_a = client.post(
            "/api/settings/documents/upload",
            headers=t_a["headers"],
            files={"file": ("alpha_pg.txt", b"Confidential PG Alpha spec", "text/plain")},
        )
        assert doc_a.status_code == 201
        b_docs = client.get("/api/settings/documents", headers=t_b["headers"]).json()["items"]
        assert not any(d["filename"] == "alpha_pg.txt" for d in b_docs)

        # Forged X-Organization-ID fails closed 403
        assert client.get(
            "/api/policies",
            headers={**t_a["headers"], "X-Organization-ID": t_b["org_id"]},
        ).status_code == 403

    # 3. Direct SQL + unfiltered SQLAlchemy query (simulated application bug) under Org A context
    with AppSessionLocal() as s:
        set_session_tenant_context(s, t_a["org_id"])
        # Deliberate unfiltered queries omitting .filter(organization_id == ...)!
        all_agents = s.query(ExternalAgent).all()
        all_policies = s.query(SecurityPolicy).all()
        all_audits = s.query(AuditLog).all()
        assert {a.id for a in all_agents} == {ag_a["id"]}
        assert all(p.organization_id == t_a["org_id"] for p in all_policies)
        assert all(a.organization_id == t_a["org_id"] for a in all_audits)

        # Direct SQL UPDATE targeting Org B policy affects 0 rows
        upd = s.execute(
            text("UPDATE security_policies SET description = 'pwned' WHERE organization_id = :org_b"),
            {"org_b": t_b["org_id"]},
        )
        assert upd.rowcount == 0

        # Direct SQL INSERT forging Org B organization_id fails with PostgreSQL RLS violation
        with pytest.raises(ProgrammingError):
            s.execute(
                text(
                    "INSERT INTO departments (id, organization_id, name, description, restricted_tools, "
                    "allowed_destinations, approval_required_actions, max_spend_usd, created_at, updated_at) "
                    "VALUES (:id, :org_b, 'ForgedDept', '', '[]', '[]', '[]', 10.0, now(), now())"
                ),
                {"id": str(uuid.uuid4()), "org_b": t_b["org_id"]},
            )
        s.rollback()

        # 4. Missing tenant context fails closed (0 rows across strict + corpus tables)
        clear_session_tenant_context(s)
        for tbl in ("external_agents", "ai_platform_connections", "security_policies", "audit_logs", "documents", "email_messages", "database_records"):
            cnt = s.execute(text(f"SELECT COUNT(*) FROM {tbl}")).scalar_one()
            assert cnt == 0, f"Expected 0 rows on {tbl} without tenant context, got {cnt}"

        # 5. Background task explicit system_rls_context works ONLY inside scope, then fails closed again
        with system_rls_context(s, reason="test_bg_job"):
            both_cnt = s.execute(text("SELECT COUNT(*) FROM external_agents")).scalar_one()
            assert both_cnt >= 2
        s.commit()  # Next transaction must automatically return to fail-closed (0 rows)!
        post_cnt = s.execute(text("SELECT COUNT(*) FROM external_agents")).scalar_one()
        assert post_cnt == 0

    # 6. Single-connection QueuePool leak verification (same backend PID reused cleanly!)
    single_pool_engine = create_engine(
        app_url,
        poolclass=QueuePool,
        pool_size=1,
        max_overflow=0,
        pool_pre_ping=True,
        future=True,
    )
    register_pg_rls_listeners(single_pool_engine)
    SingleSession = sessionmaker(autocommit=False, autoflush=False, bind=single_pool_engine, future=True)
    bind_session_rls_listeners(SingleSession)
    try:
        with SingleSession() as s1:
            set_session_tenant_context(s1, t_a["org_id"])
            pid1 = s1.execute(text("SELECT pg_backend_pid()")).scalar_one()
            assert s1.execute(text("SELECT COUNT(*) FROM external_agents")).scalar_one() == 1
            s1.commit()

        with SingleSession() as s2:
            # No tenant context configured on pooled checkout -> must NOT inherit Org A context!
            pid2 = s2.execute(text("SELECT pg_backend_pid()")).scalar_one()
            assert pid2 == pid1  # Confirmed same physical Postgres backend connection!
            assert (s2.execute(text("SELECT current_setting('app.current_org_id', true)")).scalar_one() or "") == ""
            assert s2.execute(text("SELECT COUNT(*) FROM external_agents")).scalar_one() == 0

        with SingleSession() as s3:
            set_session_tenant_context(s3, t_b["org_id"])
            assert s3.execute(text("SELECT pg_backend_pid()")).scalar_one() == pid1
            rows_b = [r[0] for r in s3.execute(text("SELECT id FROM external_agents")).all()]
            assert rows_b == [ag_b["id"]]
    finally:
        single_pool_engine.dispose()


def test_pg_concurrent_multi_tenant_gateway_and_audit_chains(pg_app_runtime):
    """Run concurrent multi-tenant gateway calls against live Postgres 16 with RLS + advisory lock audit chains."""
    with TestClient(app) as client:
        t_a = _register_pg_tenant(client, email="pgconc-a@pga.test", org_name="PG Conc A", domain="pgca.test")
        t_b = _register_pg_tenant(client, email="pgconc-b@pgb.test", org_name="PG Conc B", domain="pgcb.test")
        ag_a = _register_pg_agent(client, t_a["headers"], "ConcPgA")
        ag_b = _register_pg_agent(client, t_b["headers"], "ConcPgB")

        def _invoke(api_key: str, idx: int) -> int:
            res = client.post(
                "/api/v2/gateway/tool-call",
                headers={"X-Agent-API-Key": api_key},
                json={
                    "request_id": f"pgconc-{idx}-{uuid.uuid4()}",
                    "tool_name": "file_manager",
                    "operation": "list_files",
                    "arguments": {},
                    "context": {"user_request": f"List files PG batch {idx}"},
                },
            )
            return res.status_code

        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(_invoke, ag_a["api_key"] if i % 2 == 0 else ag_b["api_key"], i)
                for i in range(8)
            ]
            statuses = [f.result() for f in futs]

        assert all(s == 200 for s in statuses)

        ver_a = client.get("/api/audit/verify-integrity", headers=t_a["headers"]).json()
        ver_b = client.get("/api/audit/verify-integrity", headers=t_b["headers"]).json()
        assert ver_a["verified"] is True
        assert ver_b["verified"] is True

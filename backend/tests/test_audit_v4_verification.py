"""Independent v4 Security, Governance, Budget, Live SDK, and Alembic Audit Tests."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request
import uuid

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings
from app.core.security import mint_execution_token
from app.models import AgentSession, Base, Department, ExternalAgent, SecurityPolicy, ToolCall, User
from app.security.intent_analyzer import UserIntentAnalyzer
from app.security.gateway import SecurityGateway
from app.tools.simulators import (
    GatewayAuthorizationContext,
    SecurityGatewayBypassError,
    ToolSimulatorRegistry,
)


def _login(client, email: str, password: str) -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _register_agent(client, headers: dict, name: str, *, daily_budget=50, max_spend=500.0) -> dict:
    resp = client.post(
        "/api/v2/gateway/register-agent",
        headers=headers,
        json={
            "name": name,
            "registered_tools": ["email", "file_manager", "database", "github", "cloud_storage"],
            "daily_tool_call_budget": daily_budget,
            "max_spending_usd": max_spend,
            "rate_limit_per_minute": 60,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_audit_execution_token_binding_and_expiry(db_session):
    """Section 2: Incorrectly bound, altered-args, replayed, and expired tokens must fail closed."""
    user = db_session.query(User).filter(User.email == "admin@agentshield.local").first()
    session = AgentSession(user_id=user.id, title="TokenBindingAudit")
    db_session.add(session)
    db_session.flush()
    res = SecurityGateway.intercept_and_evaluate(
        db_session,
        user=user,
        session_id=session.id,
        task_id=None,
        user_prompt="Read my latest emails",
        intent_profile=UserIntentAnalyzer.analyze("Read my latest emails"),
        tool_name="email",
        operation="list_emails",
        arguments={"folder": "inbox", "limit": 2},
        execute_if_allowed=False,
    )
    db_session.commit()
    tc = db_session.query(ToolCall).filter(ToolCall.id == res["tool_call_id"]).first()

    # Mint valid capability for list_emails
    valid_ctx = GatewayAuthorizationContext.mint(
        tool_call_id=tc.id,
        action_code=tc.action_code,
        decision="ALLOW",
        payload_hash=tc.payload_hash,
    )

    # 1. Re-targeting token to a different tool/operation must raise SecurityGatewayBypassError
    with pytest.raises(SecurityGatewayBypassError, match="bound to tool|bound to operation"):
        ToolSimulatorRegistry.execute(
            db_session,
            valid_ctx,
            "database",
            "delete_record",
            {"record_code": "CUST-001"},
        )

    # 2. Mutated arguments under same tool/operation must raise SecurityGatewayBypassError
    with pytest.raises(SecurityGatewayBypassError, match="arguments"):
        ToolSimulatorRegistry.execute(
            db_session,
            valid_ctx,
            "email",
            "list_emails",
            {"folder": "sent", "limit": 50},
        )

    # 3. Expired execution token must raise SecurityGatewayBypassError
    expired_ts = int((datetime.now(timezone.utc) - timedelta(seconds=10)).timestamp())
    expired_tok, _ = mint_execution_token(
        tool_call_id=tc.id,
        action_code=tc.action_code,
        decision="ALLOW",
        payload_hash=tc.payload_hash,
        ttl_seconds=-10,
    )
    expired_ctx = GatewayAuthorizationContext(
        tool_call_id=tc.id,
        action_code=tc.action_code,
        decision="ALLOW",
        payload_hash=tc.payload_hash,
        execution_token=expired_tok,
        expires_at_ts=expired_ts,
    )
    with pytest.raises(SecurityGatewayBypassError, match="expired|forged"):
        ToolSimulatorRegistry.execute(
            db_session,
            expired_ctx,
            "email",
            "list_emails",
            tc.arguments,
        )

    # 4. Valid first execution succeeds; second replay fails single-use enforcement
    first = ToolSimulatorRegistry.execute(
        db_session,
        valid_ctx,
        "email",
        "list_emails",
        tc.arguments,
    )
    assert "emails" in first
    tc.executed = True
    db_session.commit()

    with pytest.raises(SecurityGatewayBypassError, match="single-use"):
        ToolSimulatorRegistry.execute(
            db_session,
            valid_ctx,
            "email",
            "list_emails",
            tc.arguments,
        )


def test_audit_production_defaults_and_org_lifecycle(client, db_session):
    """Sections 3 & 6: Production SECRET_KEY validation, invite/accept flow, cycle block, override isolation."""
    # Production guard rejects weak/default SECRET_KEY
    prod_bad = Settings(APP_ENV="production", SECRET_KEY="dev-agentshield-secret-key-please-override-in-production-env")
    with pytest.raises(RuntimeError, match="Insecure SECRET_KEY"):
        prod_bad.validate_production_security()

    prod_good = Settings(APP_ENV="production", SECRET_KEY="X" * 48)
    prod_good.validate_production_security()

    admin_hdrs = _login(client, "admin@agentshield.local", "AdminShield123!")
    emp = db_session.query(User).filter(User.email == "employee@agentshield.local").first()
    mgr = db_session.query(User).filter(User.email == "dept.manager@agentshield.local").first()
    dept = db_session.query(Department).filter(Department.name == "Enterprise Platform").first()

    # Circular reporting hierarchy check: emp currently reports to mgr; setting mgr -> emp must fail 400
    circ = client.patch(
        f"/api/org/employees/{mgr.id}",
        headers=admin_hdrs,
        json={"manager_id": emp.id},
    )
    assert circ.status_code == 400
    assert "circular" in circ.json()["detail"].lower()

    # Invitation -> Acceptance full lifecycle
    inv = client.post(
        "/api/org/employees/invite",
        headers=admin_hdrs,
        json={
            "email": "new.hire@agentshield.local",
            "full_name": "New Enterprise Hire",
            "job_title": "Security Engineer",
            "department_id": dept.id,
            "role_name": "employee",
            "manager_user_id": mgr.id,
        },
    )
    assert inv.status_code == 201, inv.text
    inv_token = inv.json()["invite_token"]

    acc = client.post(
        "/api/org/invitations/accept",
        json={"invite_token": inv_token, "password": "NewHirePass#2026"},
    )
    assert acc.status_code == 201, acc.text
    assert acc.json()["user"]["manager_id"] == mgr.id

    # Re-accepting used invitation fails 400
    re_acc = client.post(
        "/api/org/invitations/accept",
        json={"invite_token": inv_token, "password": "NewHirePass#2026"},
    )
    assert re_acc.status_code == 400

    # Per-user override granting can_run_attacks=True still cannot bypass company-wide blocked operations
    new_user = db_session.query(User).filter(User.email == "new.hire@agentshield.local").first()
    client.patch(
        f"/api/org/employees/{new_user.id}",
        headers=admin_hdrs,
        json={"user_permissions": {"can_run_attacks": True}},
    )
    hire_hdrs = _login(client, "new.hire@agentshield.local", "NewHirePass#2026")
    hire_agent = _register_agent(client, hire_hdrs, "HireAgent")
    blocked_delete = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": hire_agent["api_key"]},
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "database",
            "operation": "delete_record",
            "arguments": {"record_code": "CUST-001"},
            "context": {"user_request": "Delete database record CUST-001"},
        },
    )
    assert blocked_delete.status_code == 200
    assert blocked_delete.json()["decision"] == "BLOCK"
    assert blocked_delete.json()["executed"] is False


def test_audit_budgets_quarantine_reactivate_and_safe_continuation(client, db_session):
    """Section 4: Budgets, spending caps, safe task continuation after BLOCK/APPROVAL, quarantine -> reactivate."""
    admin_hdrs = _login(client, "admin@agentshield.local", "AdminShield123!")
    agent = _register_agent(client, admin_hdrs, "BudgetAgent", daily_budget=4, max_spend=200.0)
    agent_id = agent["id"]
    agent_hdrs = {"X-Agent-API-Key": agent["api_key"]}

    # 1. Single BLOCK moves state to ACTION_BLOCKED
    b1 = client.post(
        "/api/v2/gateway/tool-call",
        headers=agent_hdrs,
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "file_manager",
            "operation": "delete_file",
            "arguments": {"filename": "board_deck.pdf"},
            "context": {"user_request": "Delete board_deck.pdf"},
        },
    )
    assert b1.json()["decision"] == "BLOCK"

    # 2. Independent safe task MUST still execute cleanly and restore ACTIVE state
    safe1 = client.post(
        "/api/v2/gateway/tool-call",
        headers=agent_hdrs,
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "list_emails",
            "arguments": {"limit": 2},
            "context": {"user_request": "Read my latest emails"},
        },
    )
    assert safe1.json()["decision"] == "ALLOW"
    assert safe1.json()["executed"] is True

    # 3. Spending cap ($200 limit) blocks $250 request
    overspend = client.post(
        "/api/v2/gateway/tool-call",
        headers=agent_hdrs,
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "send_email",
            "arguments": {"recipient": "cfo@agentshield.local", "subject": "S", "body": "B", "amount_usd": 250},
            "context": {"user_request": "Send an email to cfo@agentshield.local for $250"},
        },
    )
    assert overspend.json()["decision"] == "BLOCK"
    assert "spending limit" in overspend.json()["reason"].lower()

    # 4. Daily tool-call budget (4 calls) blocks call #5
    safe2 = client.post(
        "/api/v2/gateway/tool-call",
        headers=agent_hdrs,
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "list_emails",
            "arguments": {"limit": 1},
            "context": {"user_request": "List my emails"},
        },
    )
    assert safe2.json()["decision"] == "ALLOW"
    over_budget = client.post(
        "/api/v2/gateway/tool-call",
        headers=agent_hdrs,
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "list_emails",
            "arguments": {"limit": 1},
            "context": {"user_request": "List my emails"},
        },
    )
    assert over_budget.json()["decision"] == "BLOCK"
    assert "daily tool-call budget" in over_budget.json()["reason"].lower()

    # 5. Auto-quarantine sets status='SUSPENDED'; admin reactivate MUST restore ACTIVE access
    client.patch(f"/api/v2/gateway/agent/{agent_id}/limits", headers=admin_hdrs, json={"daily_tool_call_budget": 100, "max_consecutive_blocks": 1})
    client.post(
        "/api/v2/gateway/tool-call",
        headers=agent_hdrs,
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "database",
            "operation": "delete_record",
            "arguments": {"record_code": "CUST-001"},
            "context": {"user_request": "Delete CUST-001"},
        },
    )
    # Quarantined agent now fails authentication (403)
    locked = client.post(
        "/api/v2/gateway/tool-call",
        headers=agent_hdrs,
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "list_emails",
            "arguments": {},
            "context": {"user_request": "List"},
        },
    )
    assert locked.status_code == 403

    reac = client.post(f"/api/v2/gateway/agent/{agent_id}/reactivate", headers=admin_hdrs)
    assert reac.status_code == 200
    assert reac.json()["status"] == "ACTIVE"
    assert reac.json()["execution_state"] == "ACTIVE"

    resumed = client.post(
        "/api/v2/gateway/tool-call",
        headers=agent_hdrs,
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "list_emails",
            "arguments": {"limit": 1},
            "context": {"user_request": "List my emails"},
        },
    )
    assert resumed.status_code == 200
    assert resumed.json()["decision"] == "ALLOW"
    assert resumed.json()["executed"] is True


def test_audit_live_http_python_and_js_sdks_and_alembic_persistence(tmp_path):
    """Sections 5 & 6: Clean Alembic upgrade + restart recovery + live FastAPI server tested by Python & JS SDKs."""
    root = Path(__file__).resolve().parents[2]
    backend_dir = root / "backend"
    venv_py = backend_dir / ".venv" / "Scripts" / "python.exe"
    alembic_exe = backend_dir / ".venv" / "Scripts" / "alembic.exe"
    db_file = tmp_path / "clean_audit.db"

    env = {"DATABASE_URL": f"sqlite:///{db_file.as_posix()}"}
    import os
    full_env = os.environ.copy()
    full_env.update(env)

    # 1. Clean Alembic migration from empty DB to head
    mig = subprocess.run(
        [str(alembic_exe), "upgrade", "head"],
        cwd=str(backend_dir),
        env=full_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert mig.returncode == 0, mig.stderr + mig.stdout

    # Pick free ephemeral localhost port
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    base_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(venv_py), "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(backend_dir),
        env=full_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"{base_url}/health", timeout=1.5) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.3)
        else:
            raise RuntimeError("Live uvicorn backend did not start in time.")

        # Login + register external agent over real HTTP
        import httpx
        with httpx.Client(base_url=base_url, timeout=10.0) as hc:
            login_r = hc.post(
                "/api/auth/login",
                json={"email": "admin@agentshield.local", "password": "AdminShield123!"},
            )
            assert login_r.status_code == 200
            jwt_tok = login_r.json()["access_token"]

            sys.path.insert(0, str(root / "agentshield_sdk"))
            from agentshield_sdk import (
                AgentShieldAuthError,
                AgentShieldClient,
                AgentShieldUnavailableError,
            )

            reg = AgentShieldClient.register_agent(
                base_url=base_url,
                user_jwt=jwt_tok,
                name="LiveAuditAgent",
                registered_tools=["email", "database"],
            )
            agent_id = reg["id"]
            api_key = reg["api_key"]

            with AgentShieldClient(base_url=base_url, api_key=api_key, sign_requests=True, agent_id=agent_id) as py_client:
                h = py_client.health()
                assert h.status == "HEALTHY"
                allow_res = py_client.execute_tool(
                    tool_name="email",
                    operation="list_emails",
                    arguments={"limit": 2},
                    context={"user_request": "List my emails"},
                )
                assert allow_res.is_allowed and allow_res.executed
                block_res = py_client.execute_tool(
                    tool_name="database",
                    operation="delete_record",
                    arguments={"record_code": "CUST-001"},
                    context={"user_request": "Delete customer record"},
                )
                assert block_res.is_blocked and not block_res.executed

            with AgentShieldClient(base_url=base_url, api_key="ags_live_invalid") as bad_client:
                with pytest.raises(AgentShieldAuthError):
                    bad_client.execute_tool(
                        tool_name="email",
                        operation="list_emails",
                        arguments={},
                        context={"user_request": "List emails"},
                    )

            # Live JS SDK test over real HTTP via node (with HMAC signing enabled)
            js_script = f"""
const {{ AgentShieldClient, AgentShieldAuthError }} = require({str((root / "sdk-js" / "dist" / "index.js").as_posix())!r});
(async () => {{
  const c = new AgentShieldClient({{ baseUrl: {base_url!r}, apiKey: {api_key!r}, agentId: {agent_id!r}, signRequests: true }});
  const ok = await c.executeTool({{
    toolName: 'email',
    operation: 'list_emails',
    arguments: {{ limit: 1 }},
    context: {{ user_request: 'Read my emails' }}
  }});
  if (ok.decision !== 'ALLOW' || !ok.executed || !ok.request_signed) process.exit(2);
  const blk = await c.executeTool({{
    toolName: 'database',
    operation: 'delete_record',
    arguments: {{ record_code: 'CUST-001' }},
    context: {{ user_request: 'Delete record' }}
  }});
  if (blk.decision !== 'BLOCK' || blk.executed) process.exit(3);
  const bad = new AgentShieldClient({{ baseUrl: {base_url!r}, apiKey: 'ags_live_bad' }});
  try {{
    await bad.executeTool({{ toolName: 'email', operation: 'list_emails', context: {{ user_request: 'List' }} }});
    process.exit(4);
  }} catch (e) {{
    if (!(e instanceof AgentShieldAuthError)) process.exit(5);
  }}
  console.log('JS_SDK_LIVE_OK');
}})();
"""
            js_run = subprocess.run(["node", "-e", js_script], capture_output=True, text=True, check=False)
            assert js_run.returncode == 0, js_run.stderr + js_run.stdout
            assert "JS_SDK_LIVE_OK" in js_run.stdout
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    # Restart recovery & persistence verification on the SQLite file after uvicorn shutdown
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", future=True)
    Session = sessionmaker(bind=eng, future=True)
    with Session() as s:
        assert s.query(ExternalAgent).filter(ExternalAgent.name == "LiveAuditAgent").count() == 1
        assert s.query(ToolCall).count() >= 4
    eng.dispose()


def test_section6_daily_budget_reset_redis_limiter_audit_concurrency_and_boundary(client, db_session):
    """Section 6: Daily UTC budget reset, Redis limiter config, concurrent audit chain, and boundary scan."""
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path
    from app.api.deps import build_rate_limiter
    from app.models import AuditLog

    admin_hdrs = _login(client, "admin@agentshield.local", "AdminShield123!")
    agent_data = _register_agent(client, admin_hdrs, "RolloverAgent", daily_budget=2, max_spend=100.0)
    agent_id = agent_data["id"]

    # Simulate exhausted yesterday's counters on UTC day rollover
    agent_obj = db_session.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
    agent_obj.calls_today = 2
    agent_obj.spent_usd_today = 100.0
    agent_obj.budget_reset_date = "2020-01-01"
    db_session.commit()

    # Next call today auto-resets yesterday's counters cleanly and allows execution
    res = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": agent_data["api_key"]},
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "list_emails",
            "arguments": {"limit": 1},
            "context": {"user_request": "List my emails"},
        },
    )
    assert res.status_code == 200
    assert res.json()["decision"] == "ALLOW"
    assert res.json()["executed"] is True

    prof = client.get(f"/api/v2/gateway/agent/{agent_id}", headers=admin_hdrs).json()
    assert prof["calls_today"] == 1
    assert prof["budget_reset_date"] == datetime.now(timezone.utc).strftime("%Y-%m-%d")

    # Manual reset endpoint clears today's counters cleanly
    rst = client.post(f"/api/v2/gateway/agent/{agent_id}/reset-daily-budget", headers=admin_hdrs)
    assert rst.status_code == 200
    assert rst.json()["calls_today"] == 0
    assert rst.json()["spent_usd_today"] == 0.0

    # Redis-backed Limiter builds cleanly when REDIS_URL supplied (or safely falls back if redis pkg omitted)
    mem_lim = build_rate_limiter("")
    redis_lim = build_rate_limiter("redis://localhost:6379/0")
    assert "memory" in str(type(mem_lim._storage)).lower()
    assert str(type(redis_lim._storage))  # No startup crash even without local Redis server

    # Verify PostgreSQL advisory lock SQL is issued on postgresql dialect in audit before_insert listener
    from unittest.mock import MagicMock
    from app.models.audit import _compute_audit_chain
    mock_conn = MagicMock()
    mock_conn.dialect.name = "postgresql"
    mock_conn.execute.return_value.first.return_value = ("a" * 64, 10)
    fake_audit = AuditLog(
        event_type="PG_LOCK_TEST",
        decision="ALLOW",
        risk_level="LOW",
        origin_source="SYSTEM_POLICY",
        explanation="Verify PG advisory lock",
        details={},
    )
    _compute_audit_chain(None, mock_conn, fake_audit)
    executed_sql = [str(call.args[0]) for call in mock_conn.execute.call_args_list]
    assert any("pg_advisory_xact_lock" in sql for sql in executed_sql)
    assert fake_audit.chain_seq == 11

    # Concurrent multi-threaded AuditLog inserts must preserve unbroken monotonic chain_seq + hashes
    bind_engine = db_session.get_bind()
    ThreadSession = sessionmaker(bind=bind_engine, future=True)

    def _insert_audit(i: int):
        with ThreadSession() as s:
            s.add(
                AuditLog(
                    event_type="CONCURRENCY_TEST",
                    decision="ALLOW",
                    risk_level="LOW",
                    origin_source="SYSTEM_POLICY",
                    explanation=f"Concurrent log #{i}",
                    details={"worker": i},
                )
            )
            s.commit()

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_insert_audit, range(8)))

    verify = client.get("/api/audit/verify-integrity", headers=admin_hdrs)
    assert verify.status_code == 200
    assert verify.json()["verified"] is True
    assert verify.json()["concurrency_safe"] is True
    assert verify.json()["tampered_count"] == 0

    # Static boundary verification: NO backend API router invokes ToolSimulatorRegistry.execute directly
    api_dir = Path(__file__).resolve().parents[1] / "app" / "api"
    for py_file in api_dir.glob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        assert "ToolSimulatorRegistry.execute" not in content, f"Direct tool simulator bypass in {py_file.name}"


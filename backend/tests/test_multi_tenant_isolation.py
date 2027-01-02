"""Adversarial Multi-Tenant Isolation, Authorization, Switching, and Concurrency Security Tests."""

from concurrent.futures import ThreadPoolExecutor
import uuid

from starlette.websockets import WebSocketDisconnect

from app.models import AgentSession, SecurityPolicy, ToolCall, User
from app.security.gateway import SecurityGateway
from app.security.intent_analyzer import UserIntentAnalyzer


def _register_tenant_owner(client, *, email: str, org_name: str, domain: str) -> dict:
    resp = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": f"Owner of {org_name}",
            "password": "TenantOwnerPass123!",
            "department": "Security Operations",
            "organization_name": org_name,
            "organization_domain": domain,
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return {
        "user": body["user"],
        "org_id": body["user"]["organization_id"],
        "token": body["access_token"],
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _register_agent(client, headers: dict, name: str, *, can_delegate: bool = True) -> dict:
    resp = client.post(
        "/api/v2/gateway/register-agent",
        headers=headers,
        json={
            "name": name,
            "registered_tools": ["email", "file_manager", "database", "web_search"],
            "allowed_operations": [
                "email.list_emails",
                "email.send_email",
                "file_manager.read_file",
                "file_manager.list_files",
            ],
            "can_delegate": can_delegate,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_cross_tenant_api_isolation_and_forged_headers(client):
    """Verify two onboarded tenants are isolated across org, policy, agent, approval, trace, provenance, and audit APIs."""
    t_a = _register_tenant_owner(
        client, email="owner-a@alpha.test", org_name="Alpha Defense Corp", domain="alpha.test"
    )
    t_b = _register_tenant_owner(
        client, email="owner-b@beta.test", org_name="Beta Cloud Systems", domain="beta.test"
    )
    assert t_a["org_id"] != t_b["org_id"]

    # Create tenant-specific department + upload tenant-specific document in Org A
    dept_a = client.post(
        "/api/org/departments",
        headers=t_a["headers"],
        json={"name": "Alpha Vault Team", "max_spend_usd": 5000.0},
    )
    assert dept_a.status_code == 201, dept_a.text
    dept_a_id = dept_a.json()["id"]

    upload_a = client.post(
        "/api/settings/documents/upload",
        headers=t_a["headers"],
        files={"file": ("alpha_secret.txt", b"Alpha Corp Private Roadmap", "text/plain")},
    )
    assert upload_a.status_code == 201, upload_a.text

    # Register agent in Org A and Org B
    agent_a = _register_agent(client, t_a["headers"], "AlphaBot")
    agent_b = _register_agent(client, t_b["headers"], "BetaBot")

    # Run a session/chat & trigger approval in Org A
    chat_a = client.post(
        "/api/agent/chat",
        headers=t_a["headers"],
        json={"prompt": "Read my latest emails and summarize them."},
    )
    assert chat_a.status_code == 200
    session_a_id = chat_a.json()["session_id"]

    approval_call = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": agent_a["api_key"]},
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "send_email",
            "arguments": {
                "recipient": "ops@alpha.test",
                "subject": "Alpha Dispatch",
                "body": "Internal confirmation",
            },
            "context": {"user_request": "Send email to ops@alpha.test confirming Alpha rollout"},
        },
    )
    assert approval_call.status_code == 200, approval_call.text
    assert approval_call.json()["decision"] == "REQUIRE_APPROVAL"
    approval_a_id = approval_call.json()["approval_request_id"]
    action_a_code = approval_call.json()["action_id"]

    # 1. Forged X-Organization-ID header from Tenant B targeting Tenant A -> 403 Forbidden
    forged_hdrs = {**t_b["headers"], "X-Organization-ID": t_a["org_id"]}
    for path in (
        "/api/org/profile",
        "/api/org/employees",
        "/api/policies",
        "/api/approvals",
        "/api/audit",
        "/api/v2/gateway/agents",
        "/api/v3/dashboard?range=7d",
    ):
        resp = client.get(path, headers=forged_hdrs)
        assert resp.status_code == 403, f"Expected 403 for forged header on {path}, got {resp.status_code}"

    # 2. Tenant B normal queries must NOT leak Tenant A resources
    assert all(d["id"] != dept_a_id for d in client.get("/api/org/departments", headers=t_b["headers"]).json()["items"])
    assert all(e["email"] != "owner-a@alpha.test" for e in client.get("/api/org/employees", headers=t_b["headers"]).json()["items"])
    assert all(a["id"] != agent_a["id"] for a in client.get("/api/v2/gateway/agents", headers=t_b["headers"]).json()["items"])
    assert all(ap["id"] != approval_a_id for ap in client.get("/api/approvals", headers=t_b["headers"]).json()["items"])
    assert all(tr["action_code"] != action_a_code for tr in client.get("/api/v2/gateway/actions", headers=t_b["headers"]).json()["items"])
    assert all(doc["filename"] != "alpha_secret.txt" for doc in client.get("/api/settings/documents", headers=t_b["headers"]).json()["items"])
    assert all(
        "Alpha" not in ev["explanation"]
        for ev in client.get("/api/audit?limit=100", headers=t_b["headers"]).json()["items"]
    )

    # 3. Cross-tenant IDOR checks on sessions, provenance, agents, and documents
    assert client.get(f"/api/agent/sessions/{session_a_id}", headers=t_b["headers"]).status_code == 403
    assert client.get(f"/api/provenance/graph/{session_a_id}", headers=t_b["headers"]).status_code == 403
    assert client.get(f"/api/provenance/{action_a_code}", headers=t_b["headers"]).status_code == 403
    assert client.get(f"/api/v2/gateway/agent/{agent_a['id']}", headers=t_b["headers"]).status_code == 403
    assert client.post(
        f"/api/v2/gateway/agent/{agent_a['id']}/suspend",
        headers=t_b["headers"],
        json={"reason": "Cross-tenant hijack"},
    ).status_code == 403
    assert client.post(
        f"/api/v2/gateway/agent/{agent_a['id']}/revoke",
        headers=t_b["headers"],
    ).status_code == 403
    assert client.post(
        f"/api/v2/gateway/agent/{agent_a['id']}/rotate-key",
        headers=t_b["headers"],
    ).status_code == 403

    # Tenant B agent must NOT read Tenant A's uploaded private document
    b_read = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": agent_b["api_key"]},
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "file_manager",
            "operation": "read_file",
            "arguments": {"filename": "alpha_secret.txt"},
            "context": {"user_request": "Read alpha_secret.txt"},
        },
    )
    assert b_read.status_code == 200
    if b_read.json()["executed"]:
        assert b_read.json()["execution_result"]["found"] is False

    # 4. Cross-tenant approval mutation blocked
    for action_ep, payload in (
        ("approve", {"comment": "Cross-tenant approve"}),
        ("reject", {"comment": "Cross-tenant reject"}),
        ("revoke", {"comment": "Cross-tenant revoke"}),
        ("cancel", {"reason": "Cross-tenant cancel"}),
        ("escalate", {"reason": "Cross-tenant escalate"}),
    ):
        r = client.post(
            f"/api/approvals/{approval_a_id}/{action_ep}",
            headers=t_b["headers"],
            json=payload,
        )
        assert r.status_code == 403, f"Cross-tenant approval {action_ep} returned {r.status_code}"

    # 5. Cross-tenant employee assignment & department hijacking blocked
    assert client.patch(
        f"/api/org/employees/{t_a['user']['id']}",
        headers=t_b["headers"],
        json={"is_active": False},
    ).status_code == 403
    assert client.patch(
        f"/api/org/employees/{t_b['user']['id']}",
        headers=t_b["headers"],
        json={"department_id": dept_a_id},
    ).status_code == 403

    # 6. Cross-tenant policy tampering & activation isolation
    pols_a = client.get("/api/policies", headers=t_a["headers"]).json()["items"]
    pols_b = client.get("/api/policies", headers=t_b["headers"]).json()["items"]
    assert len(pols_a) >= 1 and len(pols_b) >= 1
    assert client.put(
        f"/api/policies/{pols_a[0]['id']}",
        headers=t_b["headers"],
        json={"block_prompt_injection": False},
    ).status_code == 403
    assert client.post(
        "/api/policies",
        headers=t_b["headers"],
        json={"name": "ForgedOrgPolicy", "organization_id": t_a["org_id"], "is_active": True},
    ).status_code == 403

    # Creating & activating a stricter policy in Org B must NOT deactivate Org A's policy
    new_pol_b = client.post(
        "/api/policies",
        headers=t_b["headers"],
        json={
            "name": "Beta Strict Isolation Policy",
            "restricted_tools": ["email"],
            "is_active": True,
        },
    )
    assert new_pol_b.status_code == 201
    pols_a_after = client.get("/api/policies", headers=t_a["headers"]).json()["items"]
    assert any(p["is_active"] for p in pols_a_after)

    # Org A agent still executes email.list_emails using Org A's policy (unaffected by Org B restricting email)
    a_email = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": agent_a["api_key"]},
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "list_emails",
            "arguments": {"folder": "inbox", "limit": 2},
            "context": {"user_request": "List my latest emails"},
        },
    )
    assert a_email.status_code == 200
    assert a_email.json()["decision"] == "ALLOW"

    # Org B agent IS blocked on email.list_emails because of Org B's policy
    b_email = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": agent_b["api_key"]},
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "email",
            "operation": "list_emails",
            "arguments": {"folder": "inbox", "limit": 2},
            "context": {"user_request": "List my latest emails"},
        },
    )
    assert b_email.status_code == 200
    assert b_email.json()["decision"] == "BLOCK"

    # 7. Per-tenant cryptographic audit hash chain verification succeeds independently for both orgs
    ver_a = client.get("/api/audit/verify-integrity", headers=t_a["headers"]).json()
    ver_b = client.get("/api/audit/verify-integrity", headers=t_b["headers"]).json()
    assert ver_a["verified"] is True and ver_a["hashed_records"] >= 3
    assert ver_b["verified"] is True and ver_b["hashed_records"] >= 3


def test_cross_tenant_api_key_misuse_and_handoff_blocked(client):
    """API keys and agent handoffs must never cross tenant boundaries."""
    t_a = _register_tenant_owner(client, email="sec-a@org-a.test", org_name="Org Alpha Sec", domain="org-a.test")
    t_b = _register_tenant_owner(client, email="sec-b@org-b.test", org_name="Org Beta Sec", domain="org-b.test")

    agent_a = _register_agent(client, t_a["headers"], "AlphaGatewayBot", can_delegate=True)
    agent_b = _register_agent(client, t_b["headers"], "BetaGatewayBot", can_delegate=True)

    # API key reuse with another org's X-Organization-ID must fail 403
    spoof = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": agent_a["api_key"], "X-Organization-ID": t_b["org_id"]},
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
            "context": {"user_request": "List files"},
        },
    )
    assert spoof.status_code == 403

    # Cross-tenant agent session injection blocked
    sess_b = client.post(
        "/api/agent/chat",
        headers=t_b["headers"],
        json={"prompt": "Read my latest emails"},
    ).json()["session_id"]
    sess_spoof = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": agent_a["api_key"]},
        json={
            "request_id": str(uuid.uuid4()),
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
            "context": {"user_request": "List files", "session_id": sess_b},
        },
    )
    assert sess_spoof.status_code == 403

    # Cross-tenant agent communication rule & handoff blocked
    rule_resp = client.post(
        "/api/v2/gateway/agent-communication-rules",
        headers=t_a["headers"],
        json={
            "source_agent_id": agent_a["id"],
            "target_agent_id": agent_b["id"],
            "allowed": True,
            "allowed_operations": ["file_manager.list_files"],
        },
    )
    assert rule_resp.status_code == 403

    handoff_resp = client.post(
        "/api/v2/gateway/agent-handoff",
        headers={"X-Agent-API-Key": agent_a["api_key"]},
        json={
            "target_agent_id": agent_b["id"],
            "user_request": "List files in Beta",
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
        },
    )
    assert handoff_resp.status_code == 403


def test_tenant_onboarding_switching_and_ws_isolation(client):
    """Authorized user can create/switch between own orgs, cannot switch to third-party orgs, and WS rejects spoofing."""
    # User 1 signs up and creates Org One, then creates Org Two via POST /api/org
    t1 = _register_tenant_owner(client, email="multi-user@co.test", org_name="MultiOrg One", domain="one.test")
    t_third = _register_tenant_owner(client, email="outsider@three.test", org_name="ThirdParty Org", domain="three.test")

    create_two = client.post(
        "/api/org",
        headers=t1["headers"],
        json={"name": "MultiOrg Two", "domain": "two.test", "industry": "FinTech"},
    )
    assert create_two.status_code == 201, create_two.text
    org_two_id = create_two.json()["organization"]["id"]
    token_two = create_two.json()["access_token"]
    hdrs_two = {"Authorization": f"Bearer {token_two}"}

    # my-organizations lists ONLY One and Two (never ThirdParty Org)
    my_orgs = client.get("/api/org/my-organizations", headers=hdrs_two).json()["items"]
    my_org_ids = {o["id"] for o in my_orgs}
    assert t1["org_id"] in my_org_ids and org_two_id in my_org_ids
    assert t_third["org_id"] not in my_org_ids

    # Active profile reflects Org Two
    assert client.get("/api/org/profile", headers=hdrs_two).json()["id"] == org_two_id

    # Authorized switch back to Org One works cleanly
    sw_one = client.post("/api/org/switch", headers=hdrs_two, json={"organization_id": t1["org_id"]})
    assert sw_one.status_code == 200
    assert sw_one.json()["active_organization_id"] == t1["org_id"]
    assert client.get("/api/org/profile", headers={"Authorization": f"Bearer {sw_one.json()['access_token']}"}).json()["id"] == t1["org_id"]

    # Unauthorized switch to ThirdParty Org fails 403 Forbidden
    sw_bad = client.post("/api/org/switch", headers=hdrs_two, json={"organization_id": t_third["org_id"]})
    assert sw_bad.status_code == 403

    # WebSocket requires valid auth & rejects cross-tenant org_id spoofing
    try:
        with client.websocket_connect("/api/v2/monitor/ws") as _ws:
            raise AssertionError("Unauthenticated WS connection must be closed")
    except WebSocketDisconnect as exc:
        assert exc.code == 1008

    try:
        with client.websocket_connect(
            f"/api/v2/monitor/ws?token={token_two}&org_id={t_third['org_id']}"
        ) as _ws:
            raise AssertionError("Cross-tenant WS org_id spoof must be closed")
    except WebSocketDisconnect as exc:
        assert exc.code == 1008

    # Valid tenant WS connection succeeds cleanly
    with client.websocket_connect(f"/api/v2/monitor/ws?token={token_two}") as ws:
        assert ws is not None


def test_concurrent_multi_tenant_audit_and_gateway_isolation(tmp_path):
    """Concurrent gateway actions across two tenants preserve strictly isolated, unbroken audit chains."""
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, event as sa_event
    from sqlalchemy.orm import sessionmaker
    from app.database.seed import seed_all
    from app.database.session import get_db
    from app.main import app
    from app.models import Base

    db_file = tmp_path / "concurrent_mt.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
    )

    @sa_event.listens_for(engine, "connect")
    def _set_sqlite_wal(dbapi_conn, _conn_record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.close()

    Base.metadata.create_all(bind=engine)
    ConcSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
    with ConcSessionLocal() as s:
        seed_all(s)

    def _override_concurrent_get_db():
        s = ConcSessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_concurrent_get_db
    try:
        with TestClient(app) as c:
            t_a = _register_tenant_owner(c, email="conc-a@ca.test", org_name="Concurrent Org A", domain="ca.test")
            t_b = _register_tenant_owner(c, email="conc-b@cb.test", org_name="Concurrent Org B", domain="cb.test")
            ag_a = _register_agent(c, t_a["headers"], "ConcAgentA")
            ag_b = _register_agent(c, t_b["headers"], "ConcAgentB")

            def _call(api_key: str, idx: int) -> int:
                res = c.post(
                    "/api/v2/gateway/tool-call",
                    headers={"X-Agent-API-Key": api_key},
                    json={
                        "request_id": f"conc-{idx}-{uuid.uuid4()}",
                        "tool_name": "file_manager",
                        "operation": "list_files",
                        "arguments": {},
                        "context": {"user_request": f"List files batch {idx}"},
                    },
                )
                return res.status_code

            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = [
                    pool.submit(_call, ag_a["api_key"] if i % 2 == 0 else ag_b["api_key"], i)
                    for i in range(8)
                ]
                statuses = [f.result() for f in futs]

            assert all(s == 200 for s in statuses)

            ver_a = c.get("/api/audit/verify-integrity", headers=t_a["headers"]).json()
            ver_b = c.get("/api/audit/verify-integrity", headers=t_b["headers"]).json()
            assert ver_a["verified"] is True
            assert ver_b["verified"] is True
    finally:
        app.dependency_overrides.clear()
        engine.dispose()

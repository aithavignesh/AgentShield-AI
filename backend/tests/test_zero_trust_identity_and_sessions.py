"""Zero-Trust Agent Identity & User Session Security Tests."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sys
import uuid

_SDK_DIR = str(Path(__file__).resolve().parents[2] / "agentshield_sdk")
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)

from agentshield_sdk import AgentShieldClient
import httpx

from app.api import auth as auth_module
from app.core.security import hash_api_key
from app.models import AuditLog, ExternalAgent, Role, SecurityEvent, User, UserSession


def _register_owner(client, *, email: str, org_name: str, domain: str) -> dict:
    resp = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": f"Owner {org_name}",
            "password": "ZeroTrustPass123!",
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
        "access_token": body["access_token"],
        "refresh_token": body["refresh_token"],
        "session_id": body["session_id"],
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _register_agent(client, headers: dict, name: str, *, key_ttl_days: int = 30) -> dict:
    resp = client.post(
        "/api/v2/gateway/register-agent",
        headers=headers,
        json={
            "name": name,
            "registered_tools": ["email", "file_manager"],
            "allowed_operations": ["file_manager.list_files", "email.list_emails"],
            "key_ttl_days": key_ttl_days,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_agent_short_lived_tokens_rotation_expiry_and_failure_monitoring(client, db_session):
    """Verify short-lived token exchange, key-version invalidation on rotate/revoke, expiry, and failure alerts."""
    owner = _register_owner(client, email="zt-agent@ztag.test", org_name="ZT Agent Org", domain="ztag.test")
    other = _register_owner(client, email="zt-other@zto.test", org_name="ZT Other Org", domain="zto.test")
    agent = _register_agent(client, owner["headers"], "ZeroTrustBot")

    # 1. Exchange long-lived API key for short-lived agent token
    tok_resp = client.post(
        "/api/v2/gateway/token",
        headers={"X-Agent-API-Key": agent["api_key"]},
        json={"ttl_seconds": 120, "scopes": ["file_manager"]},
    )
    assert tok_resp.status_code == 200, tok_resp.text
    tok_data = tok_resp.json()
    assert tok_data["key_version"] == 1
    assert tok_data["organization_id"] == owner["org_id"]
    short_tok = tok_data["agent_token"]

    # 2. Execute signed gateway request using short-lived X-Agent-Token
    req_id = f"st-{uuid.uuid4()}"
    ts = str(datetime.now(timezone.utc).timestamp())
    canon = json.dumps(
        {
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
            "policy_version": 1,
            "agent_id": agent["id"],
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    req_hash = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    sig = hmac.new(short_tok.encode("utf-8"), f"{ts}:{req_id}:{req_hash}".encode("utf-8"), hashlib.sha256).hexdigest()

    exec_ok = client.post(
        "/api/v2/gateway/tool-call",
        headers={
            "X-Agent-Token": short_tok,
            "X-Request-Timestamp": ts,
            "X-Request-Signature": f"sha256={sig}",
        },
        json={
            "request_id": req_id,
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
            "context": {"user_request": "List files cleanly"},
        },
    )
    assert exec_ok.status_code == 200, exec_ok.text
    assert exec_ok.json()["decision"] == "ALLOW"
    assert exec_ok.json()["request_signed"] is True

    # 3. Cross-tenant header misuse with short-lived token fails closed 403 & records alert
    bad_org = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-Token": short_tok, "X-Organization-ID": other["org_id"]},
        json={
            "request_id": f"st-bad-{uuid.uuid4()}",
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
            "context": {"user_request": "Spoof tenant"},
        },
    )
    assert bad_org.status_code == 403

    # 4. Python SDK with use_short_lived_token=True + sign_requests=True
    class _AsgiTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            r = client.request(
                method=request.method,
                url=str(request.url.raw_path.decode("utf-8")),
                headers=dict(request.headers),
                content=request.content,
            )
            return httpx.Response(status_code=r.status_code, headers=dict(r.headers), content=r.content)

    with AgentShieldClient(
        "http://testserver",
        agent["api_key"],
        agent_id=agent["id"],
        sign_requests=True,
        use_short_lived_token=True,
        transport=_AsgiTransport(),
    ) as sdk:
        sdk_res = sdk.execute_tool(
            tool_name="file_manager",
            operation="list_files",
            arguments={},
            context={"user_request": "SDK short-lived check"},
        )
        assert sdk_res.decision == "ALLOW"
        assert sdk_res.request_signed is True

    # 5. Rotate API key -> increments key_version and immediately invalidates BOTH old API key AND old short-lived tokens
    rot = client.post(f"/api/v2/gateway/agent/{agent['id']}/rotate-key", headers=owner["headers"])
    assert rot.status_code == 200, rot.text
    rot_data = rot.json()
    assert rot_data["key_version"] == 2
    assert rot_data["api_key"] != agent["api_key"]

    old_tok_retry = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-Token": short_tok},
        json={
            "request_id": f"st-old-{uuid.uuid4()}",
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
            "context": {"user_request": "Retry old short token"},
        },
    )
    assert old_tok_retry.status_code == 401

    old_key_retry = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": agent["api_key"]},
        json={
            "request_id": f"key-old-{uuid.uuid4()}",
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
            "context": {"user_request": "Retry old API key"},
        },
    )
    assert old_key_retry.status_code == 401

    # 6. Issue new short-lived token with rotated key, then explicitly revoke by JTI
    new_tok_data = client.post(
        "/api/v2/gateway/token",
        headers={"X-Agent-API-Key": rot_data["api_key"]},
        json={"ttl_seconds": 120},
    ).json()
    rev_tok = client.post(
        "/api/v2/gateway/token/revoke",
        headers=owner["headers"],
        json={"token_jti": new_tok_data["jti"], "reason": "Compromise simulation"},
    )
    assert rev_tok.status_code == 200
    assert client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-Token": new_tok_data["agent_token"]},
        json={
            "request_id": f"rev-{uuid.uuid4()}",
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
            "context": {"user_request": "Use revoked JTI"},
        },
    ).status_code == 401

    # 7. Credential expiration enforcement + failure monitoring alert
    ag_row = db_session.query(ExternalAgent).filter(ExternalAgent.id == agent["id"]).first()
    ag_row.api_key_expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    db_session.commit()

    exp_res = client.post(
        "/api/v2/gateway/tool-call",
        headers={"X-Agent-API-Key": rot_data["api_key"]},
        json={
            "request_id": f"exp-{uuid.uuid4()}",
            "tool_name": "file_manager",
            "operation": "list_files",
            "arguments": {},
            "context": {"user_request": "Call with expired key"},
        },
    )
    assert exp_res.status_code == 401

    db_session.expire_all()
    ag_row = db_session.query(ExternalAgent).filter(ExternalAgent.id == agent["id"]).first()
    assert ag_row.failed_auth_count >= 3
    alert_types = {
        ev.event_type
        for ev in db_session.query(SecurityEvent).filter(SecurityEvent.organization_id == owner["org_id"]).all()
    }
    assert "CROSS_TENANT_KEY_MISUSE" in alert_types
    assert "AGENT_CREDENTIAL_EXPIRED" in alert_types


def test_user_sessions_refresh_reuse_lockout_reauth_and_recovery(client, db_session, monkeypatch):
    """Verify server-side sessions, refresh rotation/reuse revocation, lockout, reauth, role/deactivation invalidation, and recovery."""
    owner = _register_owner(client, email="sess-owner@ztu.test", org_name="Session Hardening Org", domain="ztu.test")
    agent = _register_agent(client, owner["headers"], "PrivilegedAgent")

    # 1. Sessions list & refresh-token rotation
    sess_list = client.get("/api/auth/sessions", headers=owner["headers"])
    assert sess_list.status_code == 200
    assert len(sess_list.json()["items"]) == 1
    assert sess_list.json()["items"][0]["is_current"] is True

    ref1 = client.post("/api/auth/refresh", json={"refresh_token": owner["refresh_token"]})
    assert ref1.status_code == 200, ref1.text
    ref1_body = ref1.json()
    assert ref1_body["refresh_token"] != owner["refresh_token"]
    ref_headers = {"Authorization": f"Bearer {ref1_body['access_token']}"}

    # 2. Refreshed session requires interactive reauthentication for privileged rotate/revoke actions
    priv_denied = client.post(f"/api/v2/gateway/agent/{agent['id']}/rotate-key", headers=ref_headers)
    assert priv_denied.status_code == 403

    # Reauthenticate cleanly
    reauth = client.post("/api/auth/reauthenticate", headers=ref_headers, json={"password": "ZeroTrustPass123!"})
    assert reauth.status_code == 200
    reauth_headers = {"Authorization": f"Bearer {reauth.json()['access_token']}"}
    priv_ok = client.post(f"/api/v2/gateway/agent/{agent['id']}/rotate-key", headers=reauth_headers)
    assert priv_ok.status_code == 200

    # 3. Refresh-token reuse attack revokes the whole token family + invalidates active session
    reuse = client.post("/api/auth/refresh", json={"refresh_token": owner["refresh_token"]})
    assert reuse.status_code == 401
    assert client.get("/api/auth/me", headers=reauth_headers).status_code == 401

    # 4. Login brute-force lockout protection
    for _ in range(5):
        bad_pw = client.post("/api/auth/login", json={"email": "sess-owner@ztu.test", "password": "WrongPassword!"})
        assert bad_pw.status_code == 401
    locked = client.post("/api/auth/login", json={"email": "sess-owner@ztu.test", "password": "ZeroTrustPass123!"})
    assert locked.status_code == 429

    # Clear lock and test logout revocation
    u_row = db_session.query(User).filter(User.email == "sess-owner@ztu.test").first()
    u_row.locked_until = None
    u_row.failed_login_attempts = 0
    db_session.commit()

    login2 = client.post("/api/auth/login", json={"email": "sess-owner@ztu.test", "password": "ZeroTrustPass123!"}).json()
    hdr2 = {"Authorization": f"Bearer {login2['access_token']}"}
    assert client.post("/api/auth/logout", headers=hdr2).status_code == 200
    assert client.get("/api/auth/me", headers=hdr2).status_code == 401

    # 5. Role-change & employee-deactivation session invalidation
    owner_login = client.post("/api/auth/login", json={"email": "sess-owner@ztu.test", "password": "ZeroTrustPass123!"}).json()
    owner_hdr = {"Authorization": f"Bearer {owner_login['access_token']}"}

    inv = client.post(
        "/api/org/employees/invite",
        headers=owner_hdr,
        json={"email": "emp@ztu.test", "full_name": "Employee One", "role_name": "analyst", "job_title": "Analyst"},
    ).json()
    acc = client.post(
        "/api/org/invitations/accept",
        json={"invite_token": inv["invite_token"], "password": "EmpPassword123!"},
    )
    assert acc.status_code == 201, acc.text
    emp_hdr = {"Authorization": f"Bearer {acc.json()['access_token']}"}
    emp_id = acc.json()["user"]["id"]
    assert client.get("/api/auth/me", headers=emp_hdr).status_code == 200

    viewer_role = db_session.query(Role).filter(Role.name == "viewer").first()
    role_upd = client.patch(
        f"/api/org/employees/{emp_id}",
        headers=owner_hdr,
        json={"role_id": viewer_role.id},
    )
    assert role_upd.status_code == 200, role_upd.text
    assert client.get("/api/auth/me", headers=emp_hdr).status_code == 401

    # Re-login employee then deactivate -> immediate session invalidation
    emp_login2 = client.post("/api/auth/login", json={"email": "emp@ztu.test", "password": "EmpPassword123!"}).json()
    emp_hdr2 = {"Authorization": f"Bearer {emp_login2['access_token']}"}
    deact = client.patch(f"/api/org/employees/{emp_id}", headers=owner_hdr, json={"is_active": False})
    assert deact.status_code == 200
    assert client.get("/api/auth/me", headers=emp_hdr2).status_code == 401

    # 6. Secure single-use password recovery flow (non-enumerating + invalidates sessions)
    captured = {}

    def _capture_reset(db, *, user, raw_token):
        captured["email"] = user.email
        captured["token"] = raw_token

    monkeypatch.setattr(auth_module, "dispatch_password_reset_notification", _capture_reset)

    unknown_req = client.post("/api/auth/password-reset/request", json={"email": "nobody@ztu.test"})
    assert unknown_req.status_code == 200
    real_req = client.post("/api/auth/password-reset/request", json={"email": "sess-owner@ztu.test"})
    assert real_req.status_code == 200
    assert captured["email"] == "sess-owner@ztu.test"

    confirm = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": captured["token"], "new_password": "BrandNewStrongPassword99!"},
    )
    assert confirm.status_code == 200
    # Old owner token invalidated immediately on reset
    assert client.get("/api/auth/me", headers=owner_hdr).status_code == 401
    # Token is single-use
    assert client.post(
        "/api/auth/password-reset/confirm",
        json={"token": captured["token"], "new_password": "AnotherPassword88!"},
    ).status_code == 400
    # New password works
    final_login = client.post(
        "/api/auth/login",
        json={"email": "sess-owner@ztu.test", "password": "BrandNewStrongPassword99!"},
    )
    assert final_login.status_code == 200

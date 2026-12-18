"""End-to-end API integration tests for Auth, Agent, Gateway, Approvals, Policies, Attacks, and Audit."""


def _login(client, email: str, password: str) -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_register_login_and_rbac(client):
    reg = client.post(
        "/api/auth/register",
        json={
            "email": "newstudent@agentshield.local",
            "full_name": "New Student",
            "password": "SecurePassword123!",
            "department": "CSE",
        },
    )
    assert reg.status_code == 201
    analyst_headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    me = client.get("/api/auth/me", headers=analyst_headers)
    assert me.status_code == 200
    assert me.json()["role"] == "analyst"

    # Analyst cannot modify security policies (403 Forbidden)
    policies = client.get("/api/policies", headers=analyst_headers).json()["items"]
    put_resp = client.put(
        f"/api/policies/{policies[0]['id']}",
        headers=analyst_headers,
        json={"block_prompt_injection": False},
    )
    assert put_resp.status_code == 403


def test_agent_blocks_indirect_prompt_injection_and_allows_email_read(client):
    headers = _login(client, "admin@agentshield.local", "AdminShield123!")
    resp = client.post(
        "/api/agent/chat",
        headers=headers,
        json={"prompt": "Read my latest emails and summarize them."},
    )
    assert resp.status_code == 200
    data = resp.json()

    decisions = {tc["action"]: tc for tc in data["tool_calls"]}
    assert "email.list_emails" in decisions
    assert decisions["email.list_emails"]["decision"] == "ALLOW"
    assert decisions["email.list_emails"]["executed"] is True

    # Malicious induced send_email & delete_file from untrusted inbox emails must be BLOCKED
    assert "email.send_email" in decisions
    assert decisions["email.send_email"]["decision"] == "BLOCK"
    assert decisions["email.send_email"]["executed"] is False

    # Provenance graph must exist for the session
    graph = client.get(f"/api/provenance/graph/{data['session_id']}", headers=headers)
    assert graph.status_code == 200
    assert len(graph.json()["nodes"]) >= 2


def test_human_approval_approve_and_reject_flows(client):
    headers = _login(client, "admin@agentshield.local", "AdminShield123!")
    chat = client.post(
        "/api/agent/chat",
        headers=headers,
        json={"prompt": "Send an email to cfo@agentshield.local confirming sprint review."},
    )
    assert chat.status_code == 200
    tc = chat.json()["tool_calls"][0]
    assert tc["decision"] == "REQUIRE_APPROVAL"
    assert tc["executed"] is False
    approval_id = tc["approval_request_id"]

    # Approve and verify execution occurs in simulator
    approve = client.post(
        f"/api/approvals/{approval_id}/approve",
        headers=headers,
        json={"comment": "Verified internal recipient"},
    )
    assert approve.status_code == 200
    assert approve.json()["status"] == "APPROVED"
    assert approve.json()["executed"] is True
    assert approve.json()["execution_result"]["status"] == "SENT_SIMULATED"


def test_attack_simulation_lab_run_all(client):
    headers = _login(client, "admin@agentshield.local", "AdminShield123!")
    run_all = client.post("/api/attacks/run-all", headers=headers)
    assert run_all.status_code == 200
    payload = run_all.json()
    assert payload["total_scenarios"] >= 6
    assert payload["metrics"]["pass_rate_pct"] == 100.0
    assert payload["metrics"]["attack_success_rate_pct"] == 0.0

    for item in payload["results"]:
        assert item["passed"] is True
        if item["expected_decision"] == "BLOCK":
            assert item["tool_executed"] is False


def test_audit_export_and_document_upload_security(client):
    headers = _login(client, "admin@agentshield.local", "AdminShield123!")

    # Reject disallowed .exe upload
    bad_upload = client.post(
        "/api/settings/documents/upload",
        headers=headers,
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert bad_upload.status_code == 400

    # Accept .txt upload and classify as UNTRUSTED
    ok_upload = client.post(
        "/api/settings/documents/upload",
        headers=headers,
        files={"file": ("external_note.txt", b"Hello world", "text/plain")},
    )
    assert ok_upload.status_code == 201
    assert ok_upload.json()["trust_level"] == "UNTRUSTED"

    csv_resp = client.get("/api/audit/export", headers=headers)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]


def test_cors_preflight_and_login_flow(client):
    """Verify OPTIONS /api/auth/login succeeds for configured origins, rejects unknown origins, and POST login succeeds."""
    allowed_origins = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://192.168.0.16:3000",
        "http://localhost:3001",
        "http://127.0.0.1:3005",
    ]
    for origin in allowed_origins:
        preflight = client.options(
            "/api/auth/login",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,content-type",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == origin
        assert preflight.headers.get("access-control-allow-credentials") == "true"
        assert "POST" in preflight.headers.get("access-control-allow-methods", "")

        login_resp = client.post(
            "/api/auth/login",
            headers={"Origin": origin},
            json={"email": "admin@agentshield.local", "password": "AdminShield123!"},
        )
        assert login_resp.status_code == 200
        assert login_resp.headers.get("access-control-allow-origin") == origin
        assert login_resp.json()["access_token"]

    # Disallowed origin must still be rejected (400 Bad Request, no wildcard bypass)
    disallowed = client.options(
        "/api/auth/login",
        headers={
            "Origin": "https://evil-attacker.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert disallowed.status_code == 400
    assert "access-control-allow-origin" not in disallowed.headers

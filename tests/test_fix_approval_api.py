import uuid

from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.models import AuditReport, Finding
from rankbridge.tenancy import create_organization, create_tenant_api_key


API_KEY = "fix-approval-test-key-at-least-24-chars"


def create_client(tmp_path):
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "fix-approval.sqlite3"),
    )
    return TestClient(application)


def create_audit(client, audit_id="fix-audit", organization_id=None):
    report = AuditReport(
        target="https://example.com/",
        pages_crawled=1,
        findings=[
            Finding(
                code="TITLE_MISSING", category="metadata", severity="high",
                title="Missing title", detail="The page has no title.",
                recommendation="Add a unique page title.", url="https://example.com/",
            ),
            Finding(
                code="UNSUPPORTED_TEST", category="technical", severity="low",
                title="Unknown finding", detail="Manual review required.",
                recommendation="Review manually.", url="https://example.com/other",
            ),
        ],
    )
    project_id = str(uuid.uuid4())
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            """INSERT INTO projects (id, name, base_url, created_at, organization_id)
               VALUES (?, ?, ?, ?, ?)""",
            (project_id, "Fix test", "https://example.com/", "2026-12-01T00:00:00+00:00", organization_id),
        )
        db.execute(
            """INSERT INTO audits
               (id, project_id, status, created_at, finished_at, report_json)
               VALUES (?, ?, 'completed', ?, ?, ?)""",
            (audit_id, project_id, "2026-12-01T00:00:00+00:00",
             "2026-12-01T00:01:00+00:00", report.model_dump_json()),
        )
    return report


def create_tenant_key(client, subject, scopes):
    with api._connect(client.app.state.database_path) as db:
        organization_id, _ = create_organization(
            db, name=subject, identity_provider="test-idp", external_subject=subject,
        )
        _, raw_key = create_tenant_api_key(
            db, organization_id=organization_id, name="fix test key", scopes=scopes,
        )
    return organization_id, {"Authorization": f"Bearer {raw_key}"}


def test_fix_plan_returns_vetted_proposals_and_unsupported_findings(tmp_path):
    client = create_client(tmp_path)
    create_audit(client)
    response = client.get(
        "/v1/audits/fix-audit/fix-plan",
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert response.status_code == 200
    body = response.json()
    assert len(body["proposals"]) == 1
    proposal = body["proposals"][0]
    assert proposal["finding_code"] == "TITLE_MISSING"
    assert proposal["decision"] == "pending"
    assert proposal["execution_status"] == "not_implemented"
    assert len(proposal["proposal_id"]) == 24
    assert all(character in "0123456789abcdef" for character in proposal["proposal_id"])
    assert len(body["unsupported_findings"]) == 1
    assert "No website" in body["execution_note"]


def test_fix_decision_is_saved_and_never_applies_a_change(tmp_path):
    client = create_client(tmp_path)
    create_audit(client)
    headers = {"Authorization": f"Bearer {API_KEY}"}
    plan = client.get("/v1/audits/fix-audit/fix-plan", headers=headers).json()
    proposal_id = plan["proposals"][0]["proposal_id"]

    approved = client.post(
        "/v1/audits/fix-audit/fix-decisions",
        headers=headers,
        json={"proposal_id": proposal_id, "decision": "approved", "comment": "Reviewed by owner."},
    )
    assert approved.status_code == 200
    assert approved.json()["decision"] == "approved"
    assert approved.json()["execution_status"] == "not_implemented"

    updated = client.get("/v1/audits/fix-audit/fix-plan", headers=headers).json()
    assert updated["proposals"][0]["decision"] == "approved"
    assert updated["proposals"][0]["decision_comment"] == "Reviewed by owner."

    rejected = client.post(
        "/v1/audits/fix-audit/fix-decisions",
        headers=headers,
        json={"proposal_id": proposal_id, "decision": "rejected"},
    )
    assert rejected.status_code == 200
    assert client.get("/v1/audits/fix-audit/fix-plan", headers=headers).json()["proposals"][0]["decision"] == "rejected"


def test_fix_decision_requires_valid_proposal_and_write_scope(tmp_path):
    client = create_client(tmp_path)
    create_audit(client)
    headers = {"Authorization": f"Bearer {API_KEY}"}
    invalid = client.post(
        "/v1/audits/fix-audit/fix-decisions",
        headers=headers,
        json={"proposal_id": "0" * 24, "decision": "approved"},
    )
    assert invalid.status_code == 404

    _, read_only = create_tenant_key(client, "fix-read-only", ("audits:read",))
    plan = client.get("/v1/audits/fix-audit/fix-plan", headers=headers).json()
    proposal_id = plan["proposals"][0]["proposal_id"]
    forbidden = client.post(
        "/v1/audits/fix-audit/fix-decisions",
        headers=read_only,
        json={"proposal_id": proposal_id, "decision": "approved"},
    )
    assert forbidden.status_code == 403


def test_fix_plan_and_decisions_are_tenant_scoped(tmp_path):
    client = create_client(tmp_path)
    org_a, key_a = create_tenant_key(client, "fix-tenant-a", ("audits:read", "audits:write"))
    _, key_b = create_tenant_key(client, "fix-tenant-b", ("audits:read", "audits:write"))
    create_audit(client, audit_id="tenant-a-fix-audit", organization_id=org_a)
    assert client.get(
        "/v1/audits/tenant-a-fix-audit/fix-plan", headers=key_b
    ).status_code == 404
    assert client.post(
        "/v1/audits/tenant-a-fix-audit/fix-decisions",
        headers=key_b,
        json={"proposal_id": "0" * 24, "decision": "approved"},
    ).status_code == 404
    assert client.get(
        "/v1/audits/tenant-a-fix-audit/fix-plan", headers=key_a
    ).status_code == 200


def test_fix_plan_requires_completed_audit(tmp_path):
    client = create_client(tmp_path)
    report = AuditReport(target="https://example.com/", pages_crawled=0)
    project_id = str(uuid.uuid4())
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            """INSERT INTO projects (id, name, base_url, created_at)
               VALUES (?, ?, ?, ?)""",
            (project_id, "Pending", "https://example.com/", "2026-12-01T00:00:00+00:00"),
        )
        db.execute(
            """INSERT INTO audits (id, project_id, status, created_at, report_json)
               VALUES (?, ?, 'queued', ?, NULL)""",
            ("pending-fix-audit", project_id, "2026-12-01T00:00:00+00:00"),
        )
    response = client.get(
        "/v1/audits/pending-fix-audit/fix-plan",
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert response.status_code == 409



def test_fix_decision_updates_are_rate_limited_per_organization(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AUDIT_FIX_DECISIONS_PER_HOUR", "1")
    client = create_client(tmp_path)
    create_audit(client)
    headers = {"Authorization": f"Bearer {API_KEY}"}
    plan = client.get("/v1/audits/fix-audit/fix-plan", headers=headers).json()
    proposal_id = plan["proposals"][0]["proposal_id"]

    first = client.post(
        "/v1/audits/fix-audit/fix-decisions",
        headers=headers,
        json={"proposal_id": proposal_id, "decision": "approved"},
    )
    assert first.status_code == 200

    limited = client.post(
        "/v1/audits/fix-audit/fix-decisions",
        headers=headers,
        json={"proposal_id": proposal_id, "decision": "rejected"},
    )
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0

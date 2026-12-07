from datetime import datetime, timezone

from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.models import AuditReport
from rankbridge.tenancy import create_organization, create_tenant_api_key


OPERATOR_KEY = "tenant-budget-test-operator-key-32-chars"
SCOPES = ("projects:read", "projects:write", "audits:read", "audits:write")


def tenant_project(client, name):
    with api._connect(client.app.state.database_path) as db:
        organization_id, _ = create_organization(
            db, name=name, identity_provider="budget-test", external_subject=name,
        )
        project_id = f"project-{name}"
        db.execute(
            """INSERT INTO projects (id, name, base_url, created_at, organization_id)
               VALUES (?, ?, ?, ?, ?)""",
            (project_id, name, "https://example.com", datetime.now(timezone.utc).isoformat(), organization_id),
        )
        _, token = create_tenant_api_key(
            db, organization_id=organization_id, name="budget test key", scopes=SCOPES,
        )
    return organization_id, project_id, {"Authorization": f"Bearer {token}"}


def add_audit_usage(client, organization_id, project_id, *, audit_id, pages, status="completed"):
    now = datetime.now(timezone.utc).isoformat()
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "INSERT INTO audits (id, project_id, status, created_at) VALUES (?, ?, ?, ?)",
            (audit_id, project_id, status, now),
        )
        db.execute(
            """INSERT INTO audit_queue
               (audit_id, max_pages, max_depth, timeout, status, attempt_count, created_at, updated_at)
               VALUES (?, ?, 2, 10, ?, 0, ?, ?)""",
            (audit_id, pages, status, now, now),
        )


def test_monthly_requested_page_budget_is_tenant_scoped(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TENANT_MONTHLY_PAGE_BUDGET", "10")
    monkeypatch.setattr(
        api, "audit_site",
        lambda target, options: AuditReport(target=target, pages_crawled=1),
    )
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "tenant-budget.sqlite3"),
    )
    client = TestClient(application)
    org_a, project_a, headers_a = tenant_project(client, "budget-a")
    _, project_b, headers_b = tenant_project(client, "budget-b")
    add_audit_usage(
        client, org_a, project_a, audit_id="budget-audit-a",
        pages=10, status="completed",
    )

    blocked = client.post(
        f"/v1/projects/{project_a}/audits",
        headers=headers_a,
        json={"max_pages": 1},
    )
    assert blocked.status_code == 429
    assert "30-day requested crawl-page budget" in blocked.json()["detail"]

    allowed = client.post(
        f"/v1/projects/{project_b}/audits",
        headers=headers_b,
        json={"max_pages": 5},
    )
    assert allowed.status_code == 202
    completed = client.get(
        f"/v1/audits/{allowed.json()['id']}",
        headers=headers_b,
    )
    assert completed.status_code == 200
    assert completed.json()["status"] == "completed"


def test_active_audit_limit_is_enforced_per_workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TENANT_MAX_ACTIVE_AUDITS", "1")
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "tenant-active-limit.sqlite3"),
    )
    client = TestClient(application)
    org, project, headers = tenant_project(client, "active-limit")
    add_audit_usage(
        client, org, project, audit_id="active-audit", pages=5, status="queued",
    )
    response = client.post(
        f"/v1/projects/{project}/audits",
        headers=headers,
        json={"max_pages": 1},
    )
    assert response.status_code == 429
    assert "active audit limit" in response.json()["detail"]


def test_global_active_audit_safety_cap_is_independent(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_GLOBAL_MAX_ACTIVE_AUDITS", "1")
    monkeypatch.setenv("RANKBRIDGE_TENANT_MAX_ACTIVE_AUDITS", "5")
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "global-active-limit.sqlite3"),
    )
    client = TestClient(application)
    org, project, headers = tenant_project(client, "global-limit")
    add_audit_usage(
        client, org, project, audit_id="global-active-audit", pages=5, status="queued",
    )
    response = client.post(
        f"/v1/projects/{project}/audits",
        headers=headers,
        json={"max_pages": 1},
    )
    assert response.status_code == 429
    assert "server audit queue is full" in response.json()["detail"]



def test_audit_idempotency_key_returns_original_job_without_duplicate_queue_entry(tmp_path, monkeypatch):
    monkeypatch.setattr(
        api, "audit_site",
        lambda target, options: AuditReport(target=target, pages_crawled=1),
    )
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "audit-idempotency.sqlite3"),
    )
    client = TestClient(application)
    _, project_id, headers = tenant_project(client, "idempotency")
    headers = {**headers, "Idempotency-Key": "audit-submit-001"}

    first = client.post(
        f"/v1/projects/{project_id}/audits", headers=headers,
        json={"max_pages": 5, "max_depth": 2, "timeout": 10},
    )
    second = client.post(
        f"/v1/projects/{project_id}/audits", headers=headers,
        json={"max_pages": 5, "max_depth": 2, "timeout": 10},
    )
    assert first.status_code == second.status_code == 202
    assert first.json()["id"] == second.json()["id"]
    with api._connect(client.app.state.database_path) as db:
        assert db.execute("SELECT COUNT(*) FROM audits").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM audit_queue").fetchone()[0] == 1


def test_audit_idempotency_key_rejects_changed_payload(tmp_path):
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "audit-idempotency-conflict.sqlite3"),
    )
    client = TestClient(application)
    _, project_id, headers = tenant_project(client, "idempotency-conflict")
    headers = {**headers, "Idempotency-Key": "same-request-key"}
    url = f"/v1/projects/{project_id}/audits"
    first = client.post(url, headers=headers, json={"max_pages": 5})
    changed = client.post(url, headers=headers, json={"max_pages": 6})
    assert first.status_code == 202
    assert changed.status_code == 409
    assert "different audit request" in changed.json()["detail"]


def test_audit_idempotency_key_validates_header_format(tmp_path):
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "audit-idempotency-invalid.sqlite3"),
    )
    client = TestClient(application)
    _, project_id, headers = tenant_project(client, "idempotency-invalid")
    response = client.post(
        f"/v1/projects/{project_id}/audits",
        headers={**headers, "Idempotency-Key": "bad\\nkey"},
        json={"max_pages": 1},
    )
    assert response.status_code == 400

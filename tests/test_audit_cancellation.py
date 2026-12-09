from datetime import datetime, timezone

from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.models import AuditReport
from rankbridge.tenancy import create_organization, create_tenant_api_key
from rankbridge.worker import _finish_success, claim_next_job, process_next_job


OPERATOR_KEY = "audit-cancellation-test-operator-key"


def create_tenant_audit(client, name, audit_id, status="queued"):
    now = datetime.now(timezone.utc).isoformat()
    with api._connect(client.app.state.database_path) as db:
        organization_id, _ = create_organization(
            db, name=name, identity_provider="cancel-test", external_subject=name,
        )
        project_id = f"project-{name}"
        db.execute(
            """INSERT INTO projects (id, name, base_url, created_at, organization_id)
               VALUES (?, ?, ?, ?, ?)""",
            (project_id, name, "https://example.com", now, organization_id),
        )
        db.execute(
            "INSERT INTO audits (id, project_id, status, created_at) VALUES (?, ?, ?, ?)",
            (audit_id, project_id, status, now),
        )
        db.execute(
            """INSERT INTO audit_queue
               (audit_id, max_pages, max_depth, timeout, status, attempt_count, created_at, updated_at)
               VALUES (?, 10, 2, 10, ?, 0, ?, ?)""",
            (audit_id, status, now, now),
        )
        _, token = create_tenant_api_key(
            db, organization_id=organization_id, name="cancel test",
            scopes=("audits:read", "audits:write"),
        )
    return organization_id, {"Authorization": f"Bearer {token}"}


def test_queued_audit_can_be_cancelled_and_is_not_claimed(tmp_path):
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "cancel-queued.sqlite3"),
    )
    client = TestClient(application)
    _, headers = create_tenant_audit(client, "cancel-queued", "queued-audit")

    response = client.post("/v1/audits/queued-audit/cancel", headers=headers)
    assert response.status_code == 202
    assert response.json()["status"] == "cancelled"
    with api._connect(client.app.state.database_path) as db:
        audit = db.execute("SELECT status, error FROM audits WHERE id = ?", ("queued-audit",)).fetchone()
        queue = db.execute("SELECT status, cancel_requested FROM audit_queue WHERE audit_id = ?", ("queued-audit",)).fetchone()
    assert audit["status"] == "failed"
    assert "Cancelled" in audit["error"]
    assert queue["status"] == "failed"
    assert queue["cancel_requested"] == 1
    assert client.get("/v1/audits/queued-audit", headers=headers).json()["status"] == "cancelled"
    assert process_next_job(client.app.state.database_path, worker_id="after-cancel") is False


def test_running_audit_cancellation_is_honoured_when_worker_finishes(tmp_path):
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "cancel-running.sqlite3"),
    )
    client = TestClient(application)
    _, headers = create_tenant_audit(client, "cancel-running", "running-audit")

    job = claim_next_job(client.app.state.database_path, worker_id="active-worker")
    assert job["audit_id"] == "running-audit"

    response = client.post("/v1/audits/running-audit/cancel", headers=headers)
    assert response.status_code == 202
    assert response.json()["status"] == "cancelling"

    _finish_success(
        client.app.state.database_path, "running-audit", "active-worker",
        AuditReport(target="https://example.com", pages_crawled=1).model_dump_json(),
    )
    with api._connect(client.app.state.database_path) as db:
        audit = db.execute("SELECT status FROM audits WHERE id = ?", ("running-audit",)).fetchone()
        queue = db.execute("SELECT status, cancel_requested FROM audit_queue WHERE audit_id = ?", ("running-audit",)).fetchone()
    assert audit["status"] == "failed"
    assert queue["status"] == "failed"
    assert queue["cancel_requested"] == 1
    assert client.get("/v1/audits/running-audit", headers=headers).json()["status"] == "cancelled"


def test_cancellation_is_tenant_scoped_and_completed_audits_cannot_be_cancelled(tmp_path):
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "cancel-scope.sqlite3"),
    )
    client = TestClient(application)
    _, headers_a = create_tenant_audit(client, "cancel-tenant-a", "tenant-audit-a")
    _, headers_b = create_tenant_audit(client, "cancel-tenant-b", "tenant-audit-b")

    hidden = client.post("/v1/audits/tenant-audit-a/cancel", headers=headers_b)
    assert hidden.status_code == 404

    client.post("/v1/audits/tenant-audit-a/cancel", headers=headers_a)
    repeated = client.post("/v1/audits/tenant-audit-a/cancel", headers=headers_a)
    assert repeated.status_code == 202
    assert repeated.json()["status"] == "cancelled"

    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "UPDATE audits SET status = 'completed' WHERE id = ?",
            ("tenant-audit-b",),
        )
    completed = client.post("/v1/audits/tenant-audit-b/cancel", headers=headers_b)
    assert completed.status_code == 409


def test_running_cancel_is_preserved_if_audit_function_raises(tmp_path):
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "cancel-failure.sqlite3"),
    )
    client = TestClient(application)
    _, headers = create_tenant_audit(client, "cancel-failure", "failure-audit")

    def cancel_then_fail(target, options):
        with api._connect(client.app.state.database_path) as db:
            db.execute(
                "UPDATE audit_queue SET cancel_requested = 1 WHERE audit_id = ?",
                ("failure-audit",),
            )
        raise RuntimeError("private crawler error")

    assert process_next_job(
        client.app.state.database_path,
        worker_id="cancel-then-fail",
        audit_function=cancel_then_fail,
    )
    with api._connect(client.app.state.database_path) as db:
        audit = db.execute("SELECT status, error FROM audits WHERE id = ?", ("failure-audit",)).fetchone()
    assert audit["status"] == "failed"
    assert "private crawler" not in audit["error"]
    assert client.get("/v1/audits/failure-audit", headers=headers).json()["status"] == "cancelled"


def test_cancelled_running_job_is_not_recovered_after_worker_lease_expires(tmp_path):
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "cancel-expired-lease.sqlite3"),
    )
    client = TestClient(application)
    _, headers = create_tenant_audit(client, "cancel-expired", "expired-audit")
    claim_next_job(client.app.state.database_path, worker_id="worker-before-crash")
    response = client.post("/v1/audits/expired-audit/cancel", headers=headers)
    assert response.json()["status"] == "cancelling"
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "UPDATE audit_queue SET lease_expires_at = ? WHERE audit_id = ?",
            ("2000-01-01T00:00:00+00:00", "expired-audit"),
        )
    assert claim_next_job(
        client.app.state.database_path, worker_id="replacement-worker",
    ) is None
    with api._connect(client.app.state.database_path) as db:
        audit = db.execute("SELECT status FROM audits WHERE id = ?", ("expired-audit",)).fetchone()
        queue = db.execute("SELECT status, cancel_requested FROM audit_queue WHERE audit_id = ?", ("expired-audit",)).fetchone()
    assert audit["status"] == "failed"
    assert queue["status"] == "failed"
    assert queue["cancel_requested"] == 1

def test_audit_cancellation_attempts_are_rate_limited_per_organization(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AUDIT_CANCELLATIONS_PER_HOUR", "1")
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "cancel-rate-limit.sqlite3"),
    )
    client = TestClient(application)
    _, headers = create_tenant_audit(client, "cancel-rate-limit", "limited-audit")

    first = client.post("/v1/audits/limited-audit/cancel", headers=headers)
    assert first.status_code == 202
    second = client.post("/v1/audits/limited-audit/cancel", headers=headers)
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0

from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.tenancy import create_organization, create_tenant_api_key


OPERATOR_KEY = "test-operator-key-with-at-least-24-characters"


def _application(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "validate_public_url", lambda value: value)
    database = tmp_path / "rate-limit.sqlite3"
    app = api.create_app(api_key=OPERATOR_KEY, database_path=str(database))
    return app, database


def test_operator_api_requests_are_rate_limited_and_health_is_exempt(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_OPERATOR_API_RATE_LIMIT_PER_MINUTE", "1")
    app, _ = _application(tmp_path, monkeypatch)

    with TestClient(app) as client:
        first = client.get(
            "/v1/projects",
            headers={"Authorization": f"Bearer {OPERATOR_KEY}"},
        )
        assert first.status_code == 200
        assert first.headers["X-RateLimit-Limit"] == "1"
        assert first.headers["X-RateLimit-Remaining"] == "0"

        second = client.get(
            "/v1/projects",
            headers={"Authorization": f"Bearer {OPERATOR_KEY}"},
        )
        assert second.status_code == 429
        assert int(second.headers["Retry-After"]) > 0
        assert second.headers["X-RateLimit-Remaining"] == "0"

        assert client.get("/health").status_code == 200


def test_tenant_rate_limit_is_shared_across_keys_in_the_organization(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_API_RATE_LIMIT_PER_MINUTE", "1")
    app, database = _application(tmp_path, monkeypatch)

    with api._connect(str(database)) as db:
        organization_id, _ = create_organization(
            db,
            name="Rate limited workspace",
            identity_provider="test",
            external_subject="rate-limit-owner",
        )
        _, tenant_key = create_tenant_api_key(
            db,
            organization_id=organization_id,
            name="first key",
            scopes={"projects:read"},
        )

    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {tenant_key}"}
        assert client.get("/v1/projects", headers=headers).status_code == 200
        limited = client.get("/v1/projects", headers=headers)
        assert limited.status_code == 429
        assert limited.headers["Retry-After"]


def test_audit_submissions_have_a_separate_hourly_limit(tmp_path, monkeypatch):
    monkeypatch.setattr("rankbridge.worker.process_next_job", lambda *args, **kwargs: None)
    monkeypatch.setenv("RANKBRIDGE_OPERATOR_API_RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("RANKBRIDGE_OPERATOR_AUDIT_SUBMISSIONS_PER_HOUR", "1")
    app, _ = _application(tmp_path, monkeypatch)

    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {OPERATOR_KEY}"}
        project = client.post(
            "/v1/projects",
            headers=headers,
            json={"name": "Rate limited site", "base_url": "https://example.com"},
        )
        assert project.status_code == 201
        audit_url = f"/v1/projects/{project.json()['id']}/audits"

        first = client.post(audit_url, headers=headers, json={"max_pages": 1})
        assert first.status_code == 202
        assert first.headers["X-Audit-RateLimit-Limit"] == "1"
        assert first.headers["X-Audit-RateLimit-Remaining"] == "0"

        second = client.post(audit_url, headers=headers, json={"max_pages": 1})
        assert second.status_code == 429
        assert second.headers["Retry-After"]


def test_project_creation_attempts_have_a_separate_hourly_limit(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_OPERATOR_API_RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("RANKBRIDGE_PROJECT_CREATES_PER_HOUR", "1")
    app, _ = _application(tmp_path, monkeypatch)

    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {OPERATOR_KEY}"}
        payload = {"name": "Quota test", "base_url": "https://example.com"}

        first = client.post("/v1/projects", headers=headers, json=payload)
        assert first.status_code == 201

        second = client.post(
            "/v1/projects",
            headers=headers,
            json={"name": "Second project", "base_url": "https://second.example.com"},
        )
        assert second.status_code == 429
        assert int(second.headers["Retry-After"]) > 0

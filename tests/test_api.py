import pytest
from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.models import AuditReport


API_KEY = "test-api-key-with-at-least-24-characters"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "validate_public_url", lambda value: value)
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "rankbridge-test.sqlite3"),
    )
    return TestClient(application)


def headers():
    return {"Authorization": f"Bearer {API_KEY}"}


def test_health_is_public_and_auth_is_required(client):
    assert client.get("/health").status_code == 200
    assert client.get("/v1/projects").status_code == 401


def test_create_and_list_projects(client):
    response = client.post(
        "/v1/projects",
        headers=headers(),
        json={"name": "My website", "base_url": "https://example.com"},
    )
    assert response.status_code == 201
    project = response.json()
    assert project["name"] == "My website"

    listing = client.get("/v1/projects", headers=headers())
    assert listing.status_code == 200
    assert listing.json()[0]["id"] == project["id"]


def test_audit_job_is_persisted_and_report_can_be_retrieved(client, monkeypatch):
    def fake_audit_site(target, options):
        assert target == "https://example.com"
        assert options.max_pages == 7
        return AuditReport(target=target, pages_crawled=1)

    monkeypatch.setattr(api, "audit_site", fake_audit_site)
    project = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "Site", "base_url": "https://example.com"},
    ).json()

    created = client.post(
        f"/v1/projects/{project['id']}/audits",
        headers=headers(),
        json={"max_pages": 7, "max_depth": 1, "timeout": 5},
    )
    assert created.status_code == 202
    audit_id = created.json()["id"]

    result = client.get(f"/v1/audits/{audit_id}", headers=headers())
    assert result.status_code == 200
    assert result.json()["status"] == "completed"
    assert result.json()["report"]["pages_crawled"] == 1


def test_unknown_project_returns_404(client):
    response = client.post(
        "/v1/projects/not-a-project/audits",
        headers=headers(),
        json={},
    )
    assert response.status_code == 404


def test_api_requires_a_strong_configured_key(tmp_path):
    with pytest.raises(RuntimeError):
        api.create_app(api_key="short", database_path=str(tmp_path / "db.sqlite3"))


def test_project_detail_and_paginated_audit_history(client, monkeypatch):
    monkeypatch.setattr(
        api, "audit_site",
        lambda target, options: AuditReport(target=target, pages_crawled=2),
    )
    project = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "History", "base_url": "https://example.com"},
    ).json()

    detail = client.get(f"/v1/projects/{project['id']}", headers=headers())
    assert detail.status_code == 200
    assert detail.json()["id"] == project["id"]

    for _ in range(2):
        client.post(
            f"/v1/projects/{project['id']}/audits",
            headers=headers(), json={"max_pages": 2},
        )

    history = client.get(
        f"/v1/projects/{project['id']}/audits?limit=1&offset=0",
        headers=headers(),
    )
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["status"] == "completed"


def test_audit_queue_has_a_global_safety_cap(client):
    project = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "Queue", "base_url": "https://example.com"},
    ).json()
    with api._connect(client.app.state.database_path) as db:
        for index in range(3):
            db.execute(
                "INSERT INTO audits (id, project_id, status, created_at) VALUES (?, ?, 'queued', ?)",
                (f"queued-{index}", project["id"], "2026-12-06T00:00:00+00:00"),
            )
    response = client.post(
        f"/v1/projects/{project['id']}/audits",
        headers=headers(), json={},
    )
    assert response.status_code == 429


def test_dashboard_and_static_assets_are_served(client):
    page = client.get("/dashboard")
    assert page.status_code == 200
    assert "RankBridge AI" in page.text
    script = client.get("/dashboard/assets/dashboard.js")
    assert script.status_code == 200
    assert "localStorage" not in script.text
    assert "sessionStorage" not in script.text


def test_project_name_cannot_be_whitespace(client):
    response = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "   ", "base_url": "https://example.com"},
    )
    assert response.status_code == 422

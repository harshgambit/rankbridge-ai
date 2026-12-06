"""Browser-session authorization for the project API."""

from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.browser_auth import create_browser_session
from rankbridge.tenancy import create_organization


API_KEY = "browser-session-api-test-key-at-least-24"


def make_client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "validate_public_url", lambda value: value)
    app = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "browser-api.sqlite3"),
    )
    return TestClient(app)


def make_session(client):
    with api._connect(client.app.state.database_path) as db:
        organization_id, user_id = create_organization(
            db, name="Browser workspace", identity_provider="test-issuer",
            external_subject="browser-user",
        )
        session, token = create_browser_session(
            db, user_id=user_id, organization_id=organization_id,
        )
    return session, {"rb_session": token, "rb_csrf": session.csrf_token}


def test_browser_session_can_read_projects_without_api_key(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    session, cookies = make_session(client)

    response = client.get("/v1/projects", cookies=cookies)

    assert response.status_code == 200
    assert response.json() == []


def test_browser_session_requires_csrf_for_project_creation(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    session, cookies = make_session(client)
    payload = {"name": "Session site", "base_url": "https://example.test"}

    denied = client.post("/v1/projects", cookies=cookies, json=payload)
    assert denied.status_code == 403

    created = client.post(
        "/v1/projects", cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token}, json=payload,
    )
    assert created.status_code == 201
    assert created.json()["name"] == "Session site"


def test_browser_session_is_organization_scoped_and_audited_as_user(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    session, cookies = make_session(client)
    created = client.post(
        "/v1/projects", cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"name": "Owned site", "base_url": "https://owned.example.test"},
    )
    assert created.status_code == 201

    with api._connect(client.app.state.database_path) as db:
        event = db.execute(
            "SELECT actor_user_id, organization_id, action FROM tenant_audit_events"
        ).fetchone()

    assert event["actor_user_id"] == session.user_id
    assert event["organization_id"] == session.organization_id
    assert event["action"] == "project.created"


def test_revoked_browser_session_cannot_access_api(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    session, cookies = make_session(client)
    logout = client.post(
        "/auth/logout", cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert logout.status_code == 200

    response = client.get("/v1/projects", cookies=cookies)
    assert response.status_code == 401

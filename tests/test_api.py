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


def test_browser_security_headers_cover_dashboard_api_and_errors(client):
    for path in ("/health", "/dashboard", "/v1/projects"):
        response = client.get(path)
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["permissions-policy"] == (
            "camera=(), microphone=(), geolocation=()"
        )
        assert response.headers["x-permitted-cross-domain-policies"] == "none"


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
    progress = client.get(f"/v1/audits/{audit_id}/progress", headers=headers())
    assert progress.status_code == 200
    assert progress.json()["audit_id"] == audit_id
    assert progress.json()["status"] == "completed"
    assert progress.json()["stage"] == "completed"
    assert progress.json()["pages_crawled"] == 0
    stream = client.get(
        f"/v1/audits/{audit_id}/progress/stream", headers=headers(),
    )
    assert stream.status_code == 200
    assert stream.headers["content-type"].startswith("text/event-stream")
    assert '"stage":"queued"' in stream.text
    assert '"stage":"completed"' in stream.text
    assert "event: stream_end" in stream.text
    with api._connect(client.app.state.database_path) as db:
        queued = db.execute(
            "SELECT max_pages, max_depth, timeout, status, attempt_count FROM audit_queue WHERE audit_id = ?",
            (audit_id,),
        ).fetchone()
    assert queued["max_pages"] == 7
    assert queued["max_depth"] == 1
    assert queued["timeout"] == 5
    assert queued["status"] == "completed"
    assert queued["attempt_count"] == 1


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



def _tenant_headers(client, subject, scopes=("projects:read", "projects:write", "audits:read", "audits:write")):
    from rankbridge.tenancy import create_organization, create_tenant_api_key

    with api._connect(client.app.state.database_path) as db:
        organization_id, _ = create_organization(
            db, name=f"Org {subject}", identity_provider="test-oidc",
            external_subject=subject,
        )
        _, raw_key = create_tenant_api_key(
            db, organization_id=organization_id, name="integration-test", scopes=scopes,
        )
    return {"Authorization": f"Bearer {raw_key}"}, organization_id


def test_tenant_api_keys_are_scoped_to_their_organization(client):
    headers_a, org_a = _tenant_headers(client, "tenant-a")
    headers_b, _ = _tenant_headers(client, "tenant-b")

    project_a = client.post(
        "/v1/projects", headers=headers_a,
        json={"name": "Tenant A site", "base_url": "https://a.example.com"},
    )
    project_b = client.post(
        "/v1/projects", headers=headers_b,
        json={"name": "Tenant B site", "base_url": "https://b.example.com"},
    )
    assert project_a.status_code == 201
    assert project_b.status_code == 201

    visible = client.get("/v1/projects", headers=headers_a)
    assert visible.status_code == 200
    assert [item["id"] for item in visible.json()] == [project_a.json()["id"]]

    hidden_detail = client.get(
        f"/v1/projects/{project_b.json()['id']}", headers=headers_a,
    )
    assert hidden_detail.status_code == 404

    with api._connect(client.app.state.database_path) as db:
        owner = db.execute(
            "SELECT organization_id FROM projects WHERE id = ?",
            (project_a.json()["id"],),
        ).fetchone()
    assert owner["organization_id"] == org_a


def test_tenant_api_key_scope_is_enforced_on_write_routes(client):
    read_headers, _ = _tenant_headers(client, "read-only", scopes=("projects:read",))
    response = client.post(
        "/v1/projects", headers=read_headers,
        json={"name": "Should not exist", "base_url": "https://example.com"},
    )
    assert response.status_code == 403
    assert client.get("/v1/projects", headers=read_headers).status_code == 200


def test_tenant_key_cannot_read_another_organizations_audit(client):
    headers_a, _ = _tenant_headers(client, "audit-owner-a")
    headers_b, _ = _tenant_headers(client, "audit-owner-b")
    project = client.post(
        "/v1/projects", headers=headers_b,
        json={"name": "Private site", "base_url": "https://private.example.com"},
    ).json()
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "INSERT INTO audits (id, project_id, status, created_at) VALUES (?, ?, 'completed', ?)",
            ("private-audit", project["id"], "2026-12-06T00:00:00+00:00"),
        )
    response = client.get("/v1/audits/private-audit", headers=headers_a)
    assert response.status_code == 404



def test_tenant_activity_events_are_recorded_and_organization_scoped(client):
    headers_a, _ = _tenant_headers(client, "event-tenant-a")
    headers_b, _ = _tenant_headers(client, "event-tenant-b")

    project_a = client.post(
        "/v1/projects", headers=headers_a,
        json={"name": "Event site A", "base_url": "https://a.example.com"},
    )
    project_b = client.post(
        "/v1/projects", headers=headers_b,
        json={"name": "Event site B", "base_url": "https://b.example.com"},
    )
    assert project_a.status_code == 201
    assert project_b.status_code == 201

    events_a = client.get("/v1/events", headers=headers_a)
    assert events_a.status_code == 200
    assert len(events_a.json()) == 1
    assert events_a.json()[0]["action"] == "project.created"
    assert events_a.json()[0]["resource_id"] == project_a.json()["id"]
    assert events_a.json()[0]["metadata"] == {"name": "Event site A"}

    events_b = client.get("/v1/events", headers=headers_b)
    assert len(events_b.json()) == 1
    assert events_b.json()[0]["resource_id"] == project_b.json()["id"]


def test_activity_event_endpoint_requires_audit_read_scope(client):
    read_project_only, _ = _tenant_headers(
        client, "events-no-audit-scope", scopes=("projects:read",)
    )
    response = client.get("/v1/events", headers=read_project_only)
    assert response.status_code == 403



def test_audit_progress_endpoint_hides_unknown_audits(client):
    response = client.get("/v1/audits/not-a-real-audit/progress", headers=headers())
    assert response.status_code == 404



def test_https_file_domain_verification_round_trip(client, monkeypatch):
    import httpx

    project = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "Verified site", "base_url": "https://example.com"},
    ).json()
    challenge = client.post(
        f"/v1/projects/{project['id']}/domain-verifications",
        headers=headers(),
    )
    assert challenge.status_code == 201
    payload = challenge.json()
    assert payload["hostname"] == "example.com"
    assert payload["method"] == "https_file"
    assert payload["status"] == "pending"
    assert payload["verification_token"]
    assert payload["file_path"].startswith("/.well-known/rankbridge-verification/")

    class FakeStream:
        status_code = 200
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def iter_bytes(self):
            yield payload["verification_token"].encode("utf-8")

    monkeypatch.setattr(httpx, "stream", lambda *args, **kwargs: FakeStream())
    verified = client.post(
        f"/v1/projects/{project['id']}/domain-verifications/{payload['id']}/verify",
        headers=headers(),
    )
    assert verified.status_code == 200
    assert verified.json()["status"] == "verified"
    listing = client.get(
        f"/v1/projects/{project['id']}/domain-verifications",
        headers=headers(),
    )
    assert listing.status_code == 200
    assert listing.json()[0]["status"] == "verified"
    assert "verification_token" not in listing.json()[0]


def test_domain_verification_rejects_wrong_file_contents(client, monkeypatch):
    import httpx

    project = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "Mismatch site", "base_url": "https://example.com"},
    ).json()
    challenge = client.post(
        f"/v1/projects/{project['id']}/domain-verifications",
        headers=headers(),
    ).json()

    class FakeStream:
        status_code = 200
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def iter_bytes(self):
            yield b"not-the-verification-token"

    monkeypatch.setattr(httpx, "stream", lambda *args, **kwargs: FakeStream())
    response = client.post(
        f"/v1/projects/{project['id']}/domain-verifications/{challenge['id']}/verify",
        headers=headers(),
    )
    assert response.status_code == 409
    assert "do not match" in response.json()["detail"]


def test_domain_verification_requires_https_and_invalidates_old_challenges(client):
    insecure = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "HTTP site", "base_url": "http://example.com"},
    ).json()
    rejected = client.post(
        f"/v1/projects/{insecure['id']}/domain-verifications",
        headers=headers(),
    )
    assert rejected.status_code == 422

    secure = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "Rotating challenge", "base_url": "https://example.org"},
    ).json()
    first = client.post(
        f"/v1/projects/{secure['id']}/domain-verifications",
        headers=headers(),
    ).json()
    second = client.post(
        f"/v1/projects/{secure['id']}/domain-verifications",
        headers=headers(),
    ).json()
    assert first["id"] != second["id"]
    with api._connect(client.app.state.database_path) as db:
        old = db.execute(
            "SELECT status FROM domain_verifications WHERE id = ?",
            (first["id"],),
        ).fetchone()
    assert old["status"] == "expired"



def test_dns_txt_domain_verification_round_trip(client, monkeypatch):
    import dns.resolver

    project = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "DNS verified site", "base_url": "http://example.com"},
    ).json()
    challenge = client.post(
        f"/v1/projects/{project['id']}/domain-verifications",
        headers=headers(),
        json={"method": "dns_txt"},
    )
    assert challenge.status_code == 201
    payload = challenge.json()
    assert payload["method"] == "dns_txt"
    assert payload["dns_record_name"] == "_rankbridge-verification.example.com"
    assert payload["dns_record_type"] == "TXT"
    assert payload["dns_record_value"] == payload["verification_token"]

    class FakeTXT:
        def __init__(self, value):
            self.strings = (value.encode("utf-8"),)

    monkeypatch.setattr(
        dns.resolver, "resolve",
        lambda name, record_type, lifetime: [FakeTXT(payload["verification_token"])],
    )
    verified = client.post(
        f"/v1/projects/{project['id']}/domain-verifications/{payload['id']}/verify",
        headers=headers(),
    )
    assert verified.status_code == 200
    assert verified.json()["status"] == "verified"


def test_dns_txt_domain_verification_rejects_wrong_value(client, monkeypatch):
    import dns.resolver

    project = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "DNS mismatch", "base_url": "https://example.net"},
    ).json()
    challenge = client.post(
        f"/v1/projects/{project['id']}/domain-verifications",
        headers=headers(),
        json={"method": "dns_txt"},
    ).json()

    class FakeTXT:
        strings = (b"wrong-value",)

    monkeypatch.setattr(
        dns.resolver, "resolve",
        lambda name, record_type, lifetime: [FakeTXT()],
    )
    response = client.post(
        f"/v1/projects/{project['id']}/domain-verifications/{challenge['id']}/verify",
        headers=headers(),
    )
    assert response.status_code == 409
    assert "DNS TXT challenge was not found" in response.json()["detail"]


def test_domain_verification_migrates_legacy_https_only_constraint(tmp_path):
    import sqlite3

    path = str(tmp_path / "legacy-domain-verification.sqlite3")
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE projects (
            id TEXT PRIMARY KEY, name TEXT NOT NULL,
            base_url TEXT NOT NULL, created_at TEXT NOT NULL
        );
        INSERT INTO projects VALUES (
            'legacy-project', 'Legacy', 'https://example.com',
            '2026-12-01T00:00:00+00:00'
        );
        CREATE TABLE domain_verifications (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            organization_id TEXT, hostname TEXT NOT NULL, origin TEXT NOT NULL,
            verification_path TEXT NOT NULL, token_hash TEXT NOT NULL,
            method TEXT NOT NULL CHECK(method IN ('https_file')),
            status TEXT NOT NULL CHECK(status IN ('pending', 'verified', 'expired')),
            created_at TEXT NOT NULL, expires_at TEXT NOT NULL, verified_at TEXT
        );
        INSERT INTO domain_verifications VALUES (
            'legacy-verification', 'legacy-project', NULL, 'example.com',
            'https://example.com', '/.well-known/rankbridge-verification/legacy.txt',
            'legacy-hash', 'https_file', 'verified',
            '2026-12-01T00:00:00+00:00', '2026-12-02T00:00:00+00:00',
            '2026-12-01T00:01:00+00:00'
        );
    """)
    db.close()
    api._initialize_database(path)
    with api._connect(path) as db:
        schema = db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='domain_verifications'"
        ).fetchone()["sql"]
        row = db.execute(
            "SELECT id, method, status FROM domain_verifications WHERE id = 'legacy-verification'"
        ).fetchone()
    assert "'dns_txt'" in schema
    assert row["method"] == "https_file"
    assert row["status"] == "verified"


def test_domain_verification_creation_is_limited_per_project(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_DOMAIN_VERIFICATION_CREATIONS_PER_HOUR", "1")
    project = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "Challenge throttle", "base_url": "https://example.com"},
    ).json()
    endpoint = f"/v1/projects/{project['id']}/domain-verifications"

    first = client.post(endpoint, headers=headers())
    second = client.post(endpoint, headers=headers())

    assert first.status_code == 201
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0


def test_domain_verification_checks_are_limited_per_challenge(client, monkeypatch):
    import httpx

    monkeypatch.setenv("RANKBRIDGE_DOMAIN_VERIFICATION_ATTEMPTS_PER_MINUTE", "1")
    project = client.post(
        "/v1/projects", headers=headers(),
        json={"name": "Verification attempt throttle", "base_url": "https://example.com"},
    ).json()
    challenge = client.post(
        f"/v1/projects/{project['id']}/domain-verifications",
        headers=headers(),
    ).json()
    calls = []

    class MissingFile:
        status_code = 404
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def iter_bytes(self):
            yield b""

    def fake_stream(*args, **kwargs):
        calls.append((args, kwargs))
        return MissingFile()

    monkeypatch.setattr(httpx, "stream", fake_stream)
    endpoint = (
        f"/v1/projects/{project['id']}/domain-verifications/"
        f"{challenge['id']}/verify"
    )
    first = client.post(endpoint, headers=headers())
    second = client.post(endpoint, headers=headers())

    assert first.status_code == 409
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0
    assert len(calls) == 1

def test_audit_progress_stream_is_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "validate_public_url", lambda value: value)
    monkeypatch.setenv("RANKBRIDGE_AUDIT_PROGRESS_STREAMS_PER_HOUR", "1")
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "progress-stream-limit.sqlite3"),
    )

    with TestClient(application) as client:
        project = client.post(
            "/v1/projects", headers=headers(),
            json={"name": "Stream quota site", "base_url": "https://example.com"},
        )
        assert project.status_code == 201
        audit = client.post(
            f"/v1/projects/{project.json()['id']}/audits",
            headers=headers(), json={"max_pages": 1},
        )
        assert audit.status_code == 202
        audit_id = audit.json()["id"]
        # Make the audit terminal so the SSE response closes immediately.
        with api._connect(application.state.database_path) as db:
            db.execute(
                "UPDATE audits SET status = 'completed', finished_at = 'now' WHERE id = ?",
                (audit_id,),
            )
            db.execute(
                "UPDATE audit_queue SET status = 'completed', worker_id = NULL, "
                "lease_expires_at = NULL, updated_at = 'now' WHERE audit_id = ?",
                (audit_id,),
            )
        stream_url = f"/v1/audits/{audit_id}/progress/stream"

        first = client.get(stream_url, headers=headers())
        assert first.status_code == 200
        assert first.headers["content-type"].startswith("text/event-stream")

        blocked = client.get(stream_url, headers=headers())
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) > 0

def test_activity_event_reads_are_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_ACTIVITY_EVENT_READS_PER_HOUR", "1")
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "activity-event-limit.sqlite3"),
    )

    with TestClient(application) as client:
        first = client.get("/v1/events", headers=headers())
        assert first.status_code == 200
        assert first.json() == []

        blocked = client.get("/v1/events", headers=headers())
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) > 0

def test_team_member_reads_are_rate_limited(tmp_path, monkeypatch):
    from rankbridge.browser_auth import create_browser_session
    from rankbridge.tenancy import create_organization

    monkeypatch.setenv("RANKBRIDGE_TEAM_MEMBER_READS_PER_HOUR", "1")
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "team-member-read-limit.sqlite3"),
    )

    with TestClient(application) as client:
        with api._connect(client.app.state.database_path) as db:
            organization_id, user_id = create_organization(
                db, name="Rate Limit Org", identity_provider="test-oidc",
                external_subject="team-read-owner", email="owner@example.test",
            )
            _, session_token = create_browser_session(
                db, user_id=user_id, organization_id=organization_id,
            )
        browser_headers = {"Cookie": f"rb_session={session_token}"}

        first = client.get("/v1/team/members", headers=browser_headers)
        assert first.status_code == 200
        assert len(first.json()["members"]) == 1

        blocked = client.get("/v1/team/members", headers=browser_headers)
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) > 0


def test_team_invitation_creation_is_rate_limited(tmp_path, monkeypatch):
    from rankbridge.browser_auth import create_browser_session
    from rankbridge.tenancy import create_organization

    monkeypatch.setenv("RANKBRIDGE_TEAM_INVITATION_CREATES_PER_HOUR", "1")
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "team-invitation-create-limit.sqlite3"),
    )

    with TestClient(application) as client:
        with api._connect(client.app.state.database_path) as db:
            organization_id, user_id = create_organization(
                db, name="Invitation Limit Org", identity_provider="test-oidc",
                external_subject="team-invite-owner", email="owner@example.test",
            )
            session, session_token = create_browser_session(
                db, user_id=user_id, organization_id=organization_id,
            )
        browser_cookies = {"rb_session": session_token, "rb_csrf": session.csrf_token}
        csrf_headers = {"X-CSRF-Token": session.csrf_token}
        payload = {"email": "new-member@example.test", "role": "member"}

        first = client.post(
            "/v1/team/invitations", cookies=browser_cookies,
            headers=csrf_headers, json=payload,
        )
        assert first.status_code == 201
        assert first.json()["email"] == "new-member@example.test"
        assert first.json()["delivery"] == "manual"

        blocked = client.post(
            "/v1/team/invitations", cookies=browser_cookies,
            headers=csrf_headers, json=payload,
        )
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) > 0

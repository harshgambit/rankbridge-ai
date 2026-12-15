import base64
import secrets
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.browser_auth import create_browser_session
from rankbridge.tenancy import create_organization


API_KEY = "wordpress-route-test-key-with-24-chars"
ENCRYPTION_KEY = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def make_client(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_COOKIE_SECURE", "false")
    monkeypatch.setenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", ENCRYPTION_KEY)
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_STAGING_HOSTS", "example.com")
    monkeypatch.setattr(api, "validate_public_url", lambda url: url)
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "wordpress-routes.sqlite3"),
    )
    return TestClient(application)


def browser_identity(client, subject):
    with api._connect(client.app.state.database_path) as db:
        organization_id, user_id = create_organization(
            db, name=subject, identity_provider="test-idp", external_subject=subject,
        )
        session, token = create_browser_session(
            db, user_id=user_id, organization_id=organization_id,
        )
    return organization_id, session, {
        "rb_session": token,
        "rb_csrf": session.csrf_token,
    }


def test_wordpress_connect_list_content_and_disconnect(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    organization_id, session, cookies = browser_identity(client, "wp-owner")

    def fake_get(url, **kwargs):
        if url.endswith("/wp-json/wp/v2/users/me"):
            assert kwargs["auth"] == ("reviewer", "generatedapplicationpassword")
            assert kwargs["params"] == {"context": "edit"}
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {
                    "id": 42, "name": "Site Reviewer", "roles": ["subscriber"],
                    "capabilities": {"read": True},
                },
            )
        assert url.endswith("/wp-json/wp/v2/posts")
        assert kwargs["params"]["context"] == "view"
        assert kwargs["params"]["status"] == "publish"
        return SimpleNamespace(
            raise_for_status=lambda: None,
            headers={"X-WP-Total": "1", "X-WP-TotalPages": "1"},
            json=lambda: [{
                "id": 7, "date": "2026-12-01T00:00:00", "modified": "2026-12-02T00:00:00",
                "slug": "seo-basics", "status": "publish",
                "link": "https://example.com/seo-basics/",
                "title": {"rendered": "<strong>SEO</strong> &amp; AI"},
                "excerpt": {"rendered": "<p>A safe excerpt.</p>"},
            }],
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    connected = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/",
            "username": "reviewer",
            "application_password": "generated application password",
        },
    )
    assert connected.status_code == 201
    assert connected.json()["connected"] is True
    assert connected.json()["wp_user_id"] == 42
    assert connected.json()["write_capable"] is False

    with api._connect(client.app.state.database_path) as db:
        encrypted = db.execute(
            "SELECT encrypted_application_password FROM wordpress_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone()[0]
    assert b"generatedapplicationpassword" not in encrypted

    status = client.get("/v1/integrations/wordpress", cookies=cookies)
    assert status.status_code == 200
    assert status.json()["site_url"] == "https://example.com"

    content = client.get(
        "/v1/integrations/wordpress/content",
        params={"content_type": "posts", "page": 1, "per_page": 10},
        cookies=cookies,
    )
    assert content.status_code == 200
    assert content.json()["total"] == 1
    assert content.json()["items"][0]["title"] == "SEO & AI"
    assert content.json()["items"][0]["excerpt"] == "A safe excerpt."
    assert content.json()["read_only"] is True

    disconnected = client.delete(
        "/v1/integrations/wordpress",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert disconnected.status_code == 200
    assert disconnected.json() == {
        "disconnected": True,
        "provider_revocation": "manual_required",
    }


def test_wordpress_connect_requires_browser_session(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    response = client.post(
        "/v1/integrations/wordpress/connect",
        headers={"Authorization": f"Bearer {API_KEY}"},
        json={
            "site_url": "https://example.com",
            "username": "reviewer",
            "application_password": "generatedapplicationpassword",
        },
    )
    assert response.status_code == 403


def test_wordpress_rejects_non_https_and_missing_encryption_key(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    _, session, cookies = browser_identity(client, "wp-invalid")
    invalid = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "http://example.com",
            "username": "reviewer",
            "application_password": "generatedapplicationpassword",
        },
    )
    assert invalid.status_code == 422

    monkeypatch.delenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", raising=False)
    unavailable = client.get("/v1/integrations/wordpress/content", cookies=cookies)
    assert unavailable.status_code == 503


def test_wordpress_connection_is_tenant_scoped(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    organization_a, session_a, cookies_a = browser_identity(client, "wp-tenant-a")
    _, _, cookies_b = browser_identity(client, "wp-tenant-b")

    def fake_get(url, **kwargs):
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "id": 3, "name": "Reviewer", "roles": ["subscriber"],
                "capabilities": {"read": True},
            },
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    connected = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies_a,
        headers={"X-CSRF-Token": session_a.csrf_token},
        json={
            "site_url": "https://tenant-a.example",
            "username": "reader",
            "application_password": "tenantapasswordlongenough",
        },
    )
    assert connected.status_code == 201
    assert connected.json()["wp_user_id"] == 3

    assert client.get("/v1/integrations/wordpress", cookies=cookies_b).status_code == 404
    assert client.get("/v1/integrations/wordpress/content", cookies=cookies_b).status_code == 404


def test_wordpress_rejects_write_capable_account_before_storing_password(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    organization_id, session, cookies = browser_identity(client, "wp-admin-rejected")
    monkeypatch.setattr(
        httpx, "get",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "id": 99, "name": "Administrator", "roles": ["administrator"],
                "capabilities": {"read": True, "edit_posts": True, "manage_options": True},
            },
        ),
    )
    response = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com",
            "username": "administrator",
            "application_password": "adminapplicationpasswordlong",
        },
    )
    assert response.status_code == 422
    assert "write capabilities" in response.json()["detail"]
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM wordpress_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is None


def test_wordpress_write_mode_requires_restricted_edit_capabilities(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    _, session, cookies = browser_identity(client, "wp-restricted-writer")
    monkeypatch.setattr(
        httpx, "get",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "id": 77, "name": "Restricted Editor", "roles": ["custom_seo_editor"],
                "capabilities": {
                    "read": True, "edit_posts": True,
                    "edit_published_posts": True,
                },
            },
        ),
    )
    response = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com",
            "username": "restricted-editor",
            "application_password": "restrictededitorpasswordlong",
            "allow_writes": True,
        },
    )
    assert response.status_code == 201
    assert response.json()["write_enabled"] is True
    assert response.json()["write_capable"] is True


def test_wordpress_write_mode_rejects_administrator_capabilities(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    organization_id, session, cookies = browser_identity(client, "wp-admin-write-rejected")
    monkeypatch.setattr(
        httpx, "get",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "id": 99, "name": "Administrator", "roles": ["administrator"],
                "capabilities": {
                    "read": True, "edit_posts": True, "edit_published_posts": True,
                    "manage_options": True,
                },
            },
        ),
    )
    response = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com",
            "username": "administrator",
            "application_password": "adminapplicationpasswordlong",
            "allow_writes": True,
        },
    )
    assert response.status_code == 422
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM wordpress_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is None



def test_wordpress_write_connection_requires_staging_host_allowlist(tmp_path, monkeypatch):
    monkeypatch.delenv("RANKBRIDGE_WORDPRESS_STAGING_HOSTS", raising=False)
    client = make_client(tmp_path, monkeypatch)
    _, session, cookies = browser_identity(client, "wp-production-write-blocked")
    monkeypatch.delenv("RANKBRIDGE_WORDPRESS_STAGING_HOSTS", raising=False)
    response = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com",
            "username": "restricted-editor",
            "application_password": "restrictededitorpasswordlong",
            "allow_writes": True,
        },
    )
    assert response.status_code == 403
    assert "staging hosts" in response.json()["detail"]


def test_wordpress_connect_is_rate_limited_before_external_validation_or_storage(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_CONNECTS_PER_HOUR", "1")
    organization_id, session, cookies = browser_identity(client, "wp-connect-rate-limit")
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress/connect/hour", limit=1, window_seconds=3600,
        )

    external_calls = []
    def unexpected_get(url, **kwargs):
        external_calls.append(url)
        raise AssertionError("WordPress must not be contacted after the quota is exhausted")
    monkeypatch.setattr(httpx, "get", unexpected_get)

    response = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com",
            "username": "reviewer",
            "application_password": "generatedapplicationpassword",
        },
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    assert external_calls == []
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM wordpress_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is None
        assert db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action = 'integration.wordpress.connected'""",
            (organization_id,),
        ).fetchone()[0] == 0


def test_wordpress_disconnect_is_rate_limited_before_removal_or_audit(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_DISCONNECTS_PER_HOUR", "1")
    organization_id, session, cookies = browser_identity(client, "wp-disconnect-rate-limit")
    monkeypatch.setattr(
        httpx, "get",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "id": 42, "name": "Site Reviewer", "roles": ["subscriber"],
                "capabilities": {"read": True},
            },
        ),
    )
    connected = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com",
            "username": "reviewer",
            "application_password": "generatedapplicationpassword",
        },
    )
    assert connected.status_code == 201

    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress/disconnect/hour", limit=1, window_seconds=3600,
        )

    response = client.delete(
        "/v1/integrations/wordpress",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM wordpress_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is not None
        assert db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action = 'integration.wordpress.disconnected'""",
            (organization_id,),
        ).fetchone()[0] == 0

def test_wordpress_content_reads_are_rate_limited_before_external_request(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_CONTENT_READS_PER_HOUR", "1")
    organization_id, session, cookies = browser_identity(client, "wp-content-read-rate-limit")
    monkeypatch.setattr(
        httpx, "get",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "id": 42, "name": "Site Reviewer", "roles": ["subscriber"],
                "capabilities": {"read": True},
            },
        ),
    )
    connected = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com",
            "username": "reviewer",
            "application_password": "generatedapplicationpassword",
        },
    )
    assert connected.status_code == 201

    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress/content-read/hour", limit=1, window_seconds=3600,
        )

    external_calls = []
    def unexpected_get(url, **kwargs):
        external_calls.append(url)
        raise AssertionError("WordPress must not be contacted after the content-read quota is exhausted")
    monkeypatch.setattr(httpx, "get", unexpected_get)

    response = client.get(
        "/v1/integrations/wordpress/content",
        params={"content_type": "posts", "page": 1, "per_page": 10},
        cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    assert external_calls == []

def test_wordpress_draft_decisions_are_rate_limited_before_update_or_audit(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_DRAFT_DECISIONS_PER_HOUR", "1")
    organization_id, session, cookies = browser_identity(client, "wp-draft-decision-rate-limit")

    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress-draft-decision/hour", limit=1, window_seconds=3600,
        )

    response = client.post(
        "/v1/integrations/wordpress/drafts/00000000-0000-0000-0000-000000000000/decision",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"decision": "approved", "comment": "Reviewed"},
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action = 'integration.wordpress.content_draft.decision_updated'""",
            (organization_id,),
        ).fetchone()[0] == 0

def test_wordpress_draft_lists_are_rate_limited_before_reconciliation_or_read(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_DRAFT_LISTS_PER_HOUR", "1")
    organization_id, session, cookies = browser_identity(client, "wp-draft-list-rate-limit")

    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress-draft-list/hour", limit=1, window_seconds=3600,
        )

    response = client.get(
        "/v1/integrations/wordpress/drafts",
        params={"limit": 20, "offset": 0},
        cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action LIKE 'integration.wordpress.content_draft.%'""",
            (organization_id,),
        ).fetchone()[0] == 0

def test_wordpress_draft_apply_is_rate_limited_before_connection_or_draft_lookup(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_WRITES_PER_HOUR", "1")
    organization_id, session, cookies = browser_identity(client, "wp-draft-apply-rate-limit")

    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress-content-apply/hour", limit=1, window_seconds=3600,
        )

    response = client.post(
        "/v1/integrations/wordpress/drafts/00000000-0000-0000-0000-000000000000/apply",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action = 'integration.wordpress.content_draft.applied'""",
            (organization_id,),
        ).fetchone()[0] == 0
def test_wordpress_draft_rollback_is_rate_limited_before_connection_or_execution_lookup(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_WRITES_PER_HOUR", "1")
    organization_id, session, cookies = browser_identity(client, "wp-draft-rollback-rate-limit")

    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress-content-rollback/hour", limit=1, window_seconds=3600,
        )

    response = client.post(
        "/v1/integrations/wordpress/drafts/00000000-0000-0000-0000-000000000000/rollback",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action = 'integration.wordpress.content_draft.rolled_back'""",
            (organization_id,),
        ).fetchone()[0] == 0


def test_wordpress_lock_resolution_quota_precedes_confirmation_and_connection_lookup(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_LOCK_RESOLUTIONS_PER_HOUR", "1")
    organization_id, session, cookies = browser_identity(client, "wp-lock-resolution-quota-first")

    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress-lock-resolution/hour", limit=1, window_seconds=3600,
        )

    response = client.post(
        "/v1/integrations/wordpress/posts/42/resolve-lock",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm_manual_review": False, "comment": "Not reviewed"},
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action = 'integration.wordpress.post_lock.manually_resolved'""",
            (organization_id,),
        ).fetchone()[0] == 0



def test_wordpress_connect_requires_workspace_admin(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    organization_id, session, cookies = browser_identity(client, "wp-member-connect-denied")
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
            (organization_id, session.user_id),
        )
    external_calls = []
    monkeypatch.setattr(httpx, "get", lambda *args, **kwargs: external_calls.append(args))
    response = client.post(
        "/v1/integrations/wordpress/connect",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com",
            "username": "reviewer",
            "application_password": "generatedapplicationpassword",
        },
    )
    assert response.status_code == 403
    assert external_calls == []


def test_wordpress_disconnect_requires_workspace_admin(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    organization_id, session, cookies = browser_identity(client, "wp-viewer-disconnect-denied")
    from rankbridge.wordpress import save_wordpress_connection
    with api._connect(client.app.state.database_path) as db:
        save_wordpress_connection(
            db, organization_id=organization_id, site_url="https://example.com",
            username="reviewer", application_password="storedpassword",
            wp_user_id=42, wp_user_name="Reviewer", roles=["subscriber"],
            capabilities={"read": True}, encryption_key=ENCRYPTION_KEY,
        )
        db.execute(
            "UPDATE memberships SET role = 'viewer' WHERE organization_id = ? AND user_id = ?",
            (organization_id, session.user_id),
        )
    response = client.delete(
        "/v1/integrations/wordpress",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert response.status_code == 403
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM wordpress_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is not None

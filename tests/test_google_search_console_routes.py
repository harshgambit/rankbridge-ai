import base64
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.browser_auth import create_browser_session
from rankbridge.tenancy import create_organization


API_KEY = "gsc-route-test-key-with-at-least-24-chars"
ENCRYPTION_KEY = base64.urlsafe_b64encode(b"0123456789abcdef0123456789abcdef").decode()


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_COOKIE_SECURE", "false")
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "gsc-routes.sqlite3"),
    )
    return TestClient(application)


def configure_google(monkeypatch):
    values = {
        "RANKBRIDGE_GSC_CLIENT_ID": "google-client-id",
        "RANKBRIDGE_GSC_CLIENT_SECRET": "google-client-secret",
        "RANKBRIDGE_GSC_REDIRECT_URI": "https://app.example.test/integrations/google-search-console/callback",
        "RANKBRIDGE_TOKEN_ENCRYPTION_KEY": ENCRYPTION_KEY,
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return values


def create_browser_identity(client, subject="gsc-user"):
    with api._connect(client.app.state.database_path) as db:
        organization_id, user_id = create_organization(
            db, name="GSC workspace", identity_provider="test-idp",
            external_subject=subject,
        )
        session, token = create_browser_session(
            db, user_id=user_id, organization_id=organization_id,
        )
    return organization_id, session, {
        "rb_session": token,
        "rb_csrf": session.csrf_token,
    }


def test_gsc_connect_requires_a_browser_user(client):
    response = client.get(
        "/integrations/google-search-console/connect",
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert response.status_code == 403


def test_gsc_oauth_connect_properties_and_disconnect(client, monkeypatch):
    configure_google(monkeypatch)
    organization_id, session, cookies = create_browser_identity(client)
    login = client.get(
        "/integrations/google-search-console/connect",
        cookies=cookies,
        follow_redirects=False,
    )
    assert login.status_code == 302
    assert login.headers["location"].startswith("https://accounts.google.com/o/oauth2/v2/auth")
    state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
    assert login.cookies["rb_gsc_state"] == state

    def fake_post(url, **kwargs):
        if url == "https://oauth2.googleapis.com/revoke":
            assert kwargs["data"]["token"] == "long-lived-refresh"
            return SimpleNamespace(raise_for_status=lambda: None)
        assert url == "https://oauth2.googleapis.com/token"
        if kwargs["data"]["grant_type"] == "authorization_code":
            assert kwargs["data"]["code_verifier"]
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"access_token": "short-lived-access", "refresh_token": "long-lived-refresh", "scope": "https://www.googleapis.com/auth/webmasters.readonly"},
            )
        assert kwargs["data"]["grant_type"] == "refresh_token"
        assert kwargs["data"]["refresh_token"] == "long-lived-refresh"
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"access_token": "refreshed-access"},
        )

    def fake_get(url, **kwargs):
        assert url == "https://searchconsole.googleapis.com/webmasters/v3/sites"
        assert kwargs["headers"]["Authorization"] == "Bearer refreshed-access"
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"siteEntry": [
                {"siteUrl": "https://example.com/", "permissionLevel": "siteOwner"},
                {"siteUrl": "sc-domain:example.org", "permissionLevel": "siteFullUser"},
            ]},
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(httpx, "get", fake_get)
    callback = client.get(
        "/integrations/google-search-console/callback",
        params={"code": "google-code", "state": state},
        cookies={**cookies, "rb_gsc_state": state},
        follow_redirects=False,
    )
    assert callback.status_code == 303
    assert callback.headers["location"] == "/dashboard?gsc=connected"

    with api._connect(client.app.state.database_path) as db:
        stored = db.execute(
            "SELECT refresh_token_ciphertext FROM gsc_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone()[0]
    assert b"long-lived-refresh" not in stored

    properties = client.get(
        "/v1/integrations/google-search-console/properties", cookies=cookies
    )
    assert properties.status_code == 200
    assert properties.json()["properties"] == [
        {"site_url": "https://example.com/", "permission_level": "siteOwner", "is_owner": True},
        {"site_url": "sc-domain:example.org", "permission_level": "siteFullUser", "is_owner": False},
    ]

    disconnected = client.delete(
        "/v1/integrations/google-search-console",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert disconnected.status_code == 200
    assert disconnected.json() == {
        "disconnected": True,
        "provider_revocation": "confirmed",
    }


def test_gsc_callback_rejects_state_cookie_mismatch(client, monkeypatch):
    configure_google(monkeypatch)
    _, _, cookies = create_browser_identity(client, subject="state-mismatch")
    login = client.get(
        "/integrations/google-search-console/connect",
        cookies=cookies,
        follow_redirects=False,
    )
    state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
    response = client.get(
        "/integrations/google-search-console/callback",
        params={"code": "code", "state": state},
        cookies={**cookies, "rb_gsc_state": "wrong-state"},
    )
    assert response.status_code == 400


def test_gsc_integration_is_disabled_without_configuration(client, monkeypatch):
    for key in (
        "RANKBRIDGE_GSC_CLIENT_ID", "RANKBRIDGE_GSC_CLIENT_SECRET",
        "RANKBRIDGE_GSC_REDIRECT_URI", "RANKBRIDGE_TOKEN_ENCRYPTION_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    _, _, cookies = create_browser_identity(client, subject="not-configured")
    response = client.get("/integrations/google-search-console/connect", cookies=cookies)
    assert response.status_code == 503



def test_gsc_properties_are_rate_limited_before_connection_lookup_or_google_request(client, monkeypatch):
    configure_google(monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_GSC_PROPERTY_READS_PER_HOUR", "1")
    organization_id, _, cookies = create_browser_identity(
        client, subject="gsc-properties-rate-limit",
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="google-search-console/properties/hour",
            limit=1, window_seconds=3600,
        )

    def unexpected_google_request(*args, **kwargs):
        raise AssertionError("Google must not be called after the property-read quota is exhausted")
    monkeypatch.setattr(httpx, "post", unexpected_google_request)

    response = client.get(
        "/v1/integrations/google-search-console/properties",
        cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM gsc_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is None



def test_gsc_disconnect_removes_local_token_even_if_google_revocation_fails(client, monkeypatch):
    import httpx
    configure_google(monkeypatch)
    organization_id, session, cookies = create_browser_identity(client, subject="revoke-offline")
    from rankbridge.google_search_console import save_gsc_connection
    with api._connect(client.app.state.database_path) as db:
        save_gsc_connection(
            db, organization_id=organization_id, user_id=session.user_id,
            refresh_token="offline-refresh-token",
            encryption_key=ENCRYPTION_KEY,
        )

    def failed_revoke(url, **kwargs):
        assert url == "https://oauth2.googleapis.com/revoke"
        raise httpx.ConnectError("Google unavailable")

    monkeypatch.setattr(httpx, "post", failed_revoke)
    response = client.delete(
        "/v1/integrations/google-search-console",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert response.status_code == 200
    assert response.json() == {
        "disconnected": True,
        "provider_revocation": "not_confirmed",
    }
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM gsc_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is None



def test_gsc_schedule_mutations_are_rate_limited_before_changes(client, monkeypatch):
    configure_google(monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_GSC_SCHEDULE_MUTATIONS_PER_HOUR", "1")
    organization_id, session, cookies = create_browser_identity(
        client, subject="gsc-schedule-mutation-limit",
    )
    from rankbridge.google_search_console import save_gsc_connection
    with api._connect(client.app.state.database_path) as db:
        save_gsc_connection(
            db, organization_id=organization_id, user_id=session.user_id,
            refresh_token="gsc-refresh-token", encryption_key=ENCRYPTION_KEY,
        )
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="google-search-console/schedule-mutations/hour",
            limit=1, window_seconds=3600,
        )

    response = client.post(
        "/v1/integrations/google-search-console/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/",
            "dimension": "query",
            "row_limit": 100,
            "lookback_days": 7,
            "frequency_hours": 24,
        },
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM gsc_sync_schedules WHERE organization_id = ?",
            (organization_id,),
        ).fetchone()[0] == 0
        assert db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action = 'integration.google_search_console.schedule_created'""",
            (organization_id,),
        ).fetchone()[0] == 0



def test_gsc_disconnect_is_rate_limited_before_revocation_or_local_changes(client, monkeypatch):
    configure_google(monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_GSC_DISCONNECTS_PER_HOUR", "1")
    organization_id, session, cookies = create_browser_identity(
        client, subject="gsc-disconnect-rate-limit",
    )
    from rankbridge.google_search_console import save_gsc_connection
    with api._connect(client.app.state.database_path) as db:
        save_gsc_connection(
            db, organization_id=organization_id, user_id=session.user_id,
            refresh_token="preserve-this-refresh-token", encryption_key=ENCRYPTION_KEY,
        )
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="google-search-console/disconnect/hour",
            limit=1, window_seconds=3600,
        )

    revoke_calls = []
    def unexpected_revoke(url, **kwargs):
        revoke_calls.append(url)
        raise AssertionError("Google revocation must not run after the quota is exhausted")
    monkeypatch.setattr(httpx, "post", unexpected_revoke)

    response = client.delete(
        "/v1/integrations/google-search-console",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    assert revoke_calls == []
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM gsc_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is not None
        assert db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action = 'integration.google_search_console.disconnected'""",
            (organization_id,),
        ).fetchone()[0] == 0


def test_gsc_sync_history_is_rate_limited_before_database_read(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_GSC_SYNC_HISTORY_READS_PER_HOUR", "1")
    organization_id, _, cookies = create_browser_identity(
        client, subject="gsc-sync-history-rate-limit",
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="google-search-console/sync-history/hour",
            limit=1, window_seconds=3600,
        )

    response = client.get(
        "/v1/integrations/google-search-console/syncs",
        cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0



def test_bing_sync_history_is_rate_limited_before_history_query(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_BING_SYNC_HISTORY_READS_PER_HOUR", "1")
    organization_id, _, cookies = create_browser_identity(
        client, subject="bing-sync-history-rate-limit",
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="bing-webmaster/sync-history/hour",
            limit=1, window_seconds=3600,
        )

    response = client.get(
        "/v1/integrations/bing-webmaster/history",
        cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0



def test_bing_schedule_listing_is_rate_limited_before_schedule_query(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_BING_SCHEDULE_READS_PER_HOUR", "1")
    organization_id, _, cookies = create_browser_identity(
        client, subject="bing-schedule-list-rate-limit",
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="bing-webmaster/schedules-read/hour",
            limit=1, window_seconds=3600,
        )

    response = client.get(
        "/v1/integrations/bing-webmaster/schedules",
        cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0



def test_gsc_schedule_listing_is_rate_limited_before_schedule_query(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_GSC_SCHEDULE_READS_PER_HOUR", "1")
    organization_id, _, cookies = create_browser_identity(
        client, subject="gsc-schedule-list-rate-limit",
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="google-search-console/schedules-read/hour",
            limit=1, window_seconds=3600,
        )

    response = client.get(
        "/v1/integrations/google-search-console/schedules",
        cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0



def test_gsc_oauth_connect_is_rate_limited_before_transaction_creation(client, monkeypatch):
    configure_google(monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_GSC_OAUTH_CONNECTS_PER_HOUR", "1")
    organization_id, _, cookies = create_browser_identity(
        client, subject="gsc-oauth-connect-rate-limit",
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="google-search-console/oauth-connect/hour",
            limit=1, window_seconds=3600,
        )

    response = client.get(
        "/integrations/google-search-console/connect",
        cookies=cookies,
        follow_redirects=False,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0



def test_gsc_oauth_callback_is_rate_limited_before_state_validation(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_GSC_OAUTH_CALLBACKS_PER_HOUR", "1")
    organization_id, _, cookies = create_browser_identity(
        client, subject="gsc-oauth-callback-rate-limit",
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="google-search-console/oauth-callback/hour",
            limit=1, window_seconds=3600,
        )

    response = client.get(
        "/integrations/google-search-console/callback", cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0


def test_gsc_connect_requires_workspace_admin(client, monkeypatch):
    organization_id, session, cookies = create_browser_identity(client, subject="gsc-member-connect")
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
            (organization_id, session.user_id),
        )
    response = client.get("/integrations/google-search-console/connect", cookies=cookies)
    assert response.status_code == 403


def test_gsc_disconnect_requires_workspace_admin(client, monkeypatch):
    configure_google(monkeypatch)
    organization_id, session, cookies = create_browser_identity(client, subject="gsc-member-disconnect")
    from rankbridge.google_search_console import save_gsc_connection
    with api._connect(client.app.state.database_path) as db:
        save_gsc_connection(
            db, organization_id=organization_id, user_id=session.user_id,
            refresh_token="must-remain-connected", encryption_key=ENCRYPTION_KEY,
        )
        db.execute(
            "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
            (organization_id, session.user_id),
        )
    revoke_calls = []
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: revoke_calls.append(args))
    response = client.delete(
        "/v1/integrations/google-search-console",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert response.status_code == 403
    assert revoke_calls == []
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM gsc_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is not None



def test_gsc_callback_rejects_member_after_admin_demotion(client, monkeypatch):
    configure_google(monkeypatch)
    organization_id, session, cookies = create_browser_identity(
        client, subject="gsc-callback-demoted-admin",
    )
    login = client.get(
        "/integrations/google-search-console/connect",
        cookies=cookies,
        follow_redirects=False,
    )
    assert login.status_code == 302
    state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
    callback_cookies = {**cookies, "rb_gsc_state": state}
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
            (organization_id, session.user_id),
        )
    provider_calls = []
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: provider_calls.append(args))
    response = client.get(
        "/integrations/google-search-console/callback",
        params={"code": "authorization-code", "state": state},
        cookies=callback_cookies,
    )
    assert response.status_code == 403
    assert provider_calls == []
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM gsc_oauth_transactions WHERE organization_id = ? AND user_id = ?",
            (organization_id, session.user_id),
        ).fetchone() is not None

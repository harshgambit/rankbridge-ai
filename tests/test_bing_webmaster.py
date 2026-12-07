import base64
import json
import secrets
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import httpx
from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.bing_webmaster import (
    build_bing_traffic_report,
    consume_bing_transaction,
    create_bing_transaction,
    decrypt_bing_refresh_token,
    encrypt_bing_refresh_token,
    initialize_bing_schema,
    save_bing_connection,
)
from rankbridge.browser_auth import create_browser_session
from rankbridge.tenancy import create_organization


API_KEY = "bing-webmaster-test-key-with-at-least-24-chars"
ENCRYPTION_KEY = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
BING_REDIRECT = "https://app.example.test/integrations/bing-webmaster/callback"


def configured_client(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_COOKIE_SECURE", "false")
    monkeypatch.setenv("RANKBRIDGE_BING_CLIENT_ID", "bing-client-id")
    monkeypatch.setenv("RANKBRIDGE_BING_CLIENT_SECRET", "bing-client-secret")
    monkeypatch.setenv("RANKBRIDGE_BING_REDIRECT_URI", BING_REDIRECT)
    monkeypatch.setenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", ENCRYPTION_KEY)
    application = api.create_app(
        api_key=API_KEY, database_path=str(tmp_path / "bing-webmaster.sqlite3")
    )
    return TestClient(application, follow_redirects=False)


def create_browser_user(client, subject="bing-user", connected=True):
    with api._connect(client.app.state.database_path) as db:
        organization_id, user_id = create_organization(
            db, name="Bing workspace", identity_provider="test-idp",
            external_subject=subject,
        )
        session, token = create_browser_session(
            db, user_id=user_id, organization_id=organization_id,
        )
        if connected:
            save_bing_connection(
                db, organization_id=organization_id, user_id=user_id,
                refresh_token="bing-refresh-token", encryption_key=ENCRYPTION_KEY,
            )
    return organization_id, user_id, session, {
        "rb_session": token, "rb_csrf": session.csrf_token,
    }


def test_bing_refresh_token_is_encrypted_and_bound_to_workspace():
    ciphertext = encrypt_bing_refresh_token(
        "secret-refresh-token", ENCRYPTION_KEY, "org-a",
    )
    assert b"secret-refresh-token" not in ciphertext
    assert decrypt_bing_refresh_token(ciphertext, ENCRYPTION_KEY, "org-a") == "secret-refresh-token"
    try:
        decrypt_bing_refresh_token(ciphertext, ENCRYPTION_KEY, "org-b")
    except Exception:
        pass
    else:
        raise AssertionError("Bing token ciphertext must be bound to its organization.")


def test_bing_oauth_state_is_one_time_and_bound_to_user():
    import sqlite3

    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
    db.execute("CREATE TABLE users (id TEXT PRIMARY KEY)")
    db.execute("INSERT INTO organizations VALUES ('org-a')")
    db.execute("INSERT INTO users VALUES ('user-a')")
    initialize_bing_schema(db)
    db.commit()
    transaction = create_bing_transaction(
        db, client_id="bing-client", redirect_uri=BING_REDIRECT,
        organization_id="org-a", user_id="user-a",
    )
    parsed = urlparse(transaction.authorization_url)
    query = parse_qs(parsed.query)
    db.commit()
    assert parsed.netloc == "www.bing.com"
    assert query["scope"] == ["Webmaster.read"]
    assert query["response_type"] == ["code"]
    assert query["state"] == [transaction.state]
    assert consume_bing_transaction(
        db, state=transaction.state, organization_id="org-a", user_id="user-a",
    ) is True
    assert consume_bing_transaction(
        db, state=transaction.state, organization_id="org-a", user_id="user-a",
    ) is False


def test_bing_report_parses_provider_dates_and_aggregates_only_requested_window():
    day = int(datetime(2026, 11, 5, tzinfo=timezone.utc).timestamp() * 1000)
    stats = [
        {"Date": f"/Date({day}+0000)/", "Clicks": 12, "Impressions": 120},
        {"Date": "2026-11-06T00:00:00Z", "Clicks": 8, "Impressions": 80},
        {"Date": "2026-10-31T00:00:00Z", "Clicks": 100, "Impressions": 1000},
    ]
    report = build_bing_traffic_report(
        site_url="https://example.com/",
        start_date="2026-11-01", end_date="2026-11-30", stats=stats,
    )
    assert report["clicks"] == 20
    assert report["impressions"] == 200
    assert report["ctr"] == 0.1
    assert report["rows_returned"] == 2


def test_bing_oauth_callback_sites_sync_and_disconnect(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    organization_id, user_id, session, cookies = create_browser_user(
        client, subject="bing-oauth-flow", connected=False,
    )

    connect = client.get(
        "/integrations/bing-webmaster/connect",
        cookies=cookies,
    )
    assert connect.status_code == 302
    authorization = urlparse(connect.headers["location"])
    query = parse_qs(authorization.query)
    state = query["state"][0]
    assert query["scope"] == ["Webmaster.read"]

    def fake_post(url, **kwargs):
        assert url == "https://www.bing.com/webmasters/oauth/token"
        if kwargs["data"]["grant_type"] == "authorization_code":
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {
                    "access_token": "bing-access-token",
                    "refresh_token": "bing-refresh-token-issued",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                },
            )
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"access_token": "bing-access-token"},
        )

    def fake_get(url, **kwargs):
        assert url.endswith("/GetUserSites")
        assert kwargs["headers"]["Authorization"] == "Bearer bing-access-token"
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"d": [
                {"Url": "https://example.com/", "Name": "Example site"},
            ]},
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(httpx, "get", fake_get)
    callback = client.get(
        "/integrations/bing-webmaster/callback",
        params={"code": "bing-auth-code", "state": state},
        cookies={**cookies, "rb_bing_state": state},
    )
    assert callback.status_code == 303
    assert callback.headers["location"] == "/dashboard?bing=connected"

    status = client.get("/v1/integrations/bing-webmaster/status", cookies=cookies)
    assert status.status_code == 200
    assert status.json() == {"connected": True, "configured": True}

    sites = client.get("/v1/integrations/bing-webmaster/sites", cookies=cookies)
    assert sites.status_code == 200
    assert sites.json()[0]["site_url"] == "https://example.com/"

    def fake_post_refresh(url, **kwargs):
        assert kwargs["data"]["grant_type"] == "refresh_token"
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"access_token": "bing-refreshed-access-token"},
        )

    def fake_get_sync(url, **kwargs):
        assert kwargs["headers"]["Authorization"] == "Bearer bing-refreshed-access-token"
        if url.endswith("/GetUserSites"):
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"d": [{"Url": "https://example.com/", "Name": "Example site"}]},
            )
        assert url.endswith("/GetRankAndTrafficStats")
        day = int(datetime(2026, 11, 5, tzinfo=timezone.utc).timestamp() * 1000)
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"d": [
                {"Date": f"/Date({day}+0000)/", "Clicks": 12, "Impressions": 120},
            ]},
        )

    monkeypatch.setattr(httpx, "post", fake_post_refresh)
    monkeypatch.setattr(httpx, "get", fake_get_sync)
    sync = client.post(
        "/v1/integrations/bing-webmaster/sync",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/",
            "start_date": "2026-11-01",
            "end_date": "2026-11-30",
        },
    )
    assert sync.status_code == 201
    assert sync.json()["clicks"] == 12
    assert sync.json()["impressions"] == 120

    history = client.get("/v1/integrations/bing-webmaster/history", cookies=cookies)
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["site_url"] == "https://example.com/"

    disconnected = client.delete(
        "/v1/integrations/bing-webmaster",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert disconnected.status_code == 200
    assert disconnected.json()["disconnected"] is True
    assert disconnected.json()["provider_revocation"] == "not_supported_by_this_integration"
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM bing_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone()[0] == 0

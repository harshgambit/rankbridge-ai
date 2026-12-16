import base64
import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from datetime import datetime, timedelta, timezone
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



def test_bing_schedule_worker_persists_tenant_scoped_traffic_snapshot(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    organization_id, user_id, session, cookies = create_browser_user(
        client, subject="bing-scheduled-worker", connected=True,
    )
    now = datetime.now(timezone.utc) + timedelta(minutes=1)
    created = now.isoformat()
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            """INSERT INTO bing_sync_schedules
               (id, organization_id, site_url, lookback_days, frequency_hours,
                enabled, next_run_at, created_by_user_id, created_at, updated_at)
               VALUES ('bing-schedule-1', ?, 'https://example.com/', 28, 24,
                       1, ?, ?, ?, ?)""",
            (organization_id, created, user_id, created, created),
        )

    def fake_post(url, **kwargs):
        assert kwargs["data"]["grant_type"] == "refresh_token"
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"access_token": "bing-scheduled-access"},
        )

    end_day = now.date() - timedelta(days=3)
    sample_day = end_day - timedelta(days=2)
    sample_ms = int(datetime(
        sample_day.year, sample_day.month, sample_day.day,
        tzinfo=timezone.utc,
    ).timestamp() * 1000)

    def fake_get(url, **kwargs):
        assert kwargs["headers"]["Authorization"] == "Bearer bing-scheduled-access"
        if url.endswith("/GetUserSites"):
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"d": [{"Url": "https://example.com/"}]},
            )
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"d": [
                {"Date": f"/Date({sample_ms}+0000)/", "Clicks": 7, "Impressions": 70},
            ]},
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(httpx, "get", fake_get)
    from rankbridge.bing_scheduler import process_due_bing_schedules
    assert process_due_bing_schedules(
        client.app.state.database_path, worker_id="bing-worker-one", now=now,
    ) == 1

    with api._connect(client.app.state.database_path) as db:
        sync = db.execute(
            "SELECT report_json FROM bing_syncs WHERE organization_id = ?",
            (organization_id,),
        ).fetchone()
        schedule = db.execute(
            """SELECT last_run_at, next_run_at, last_error, worker_id
               FROM bing_sync_schedules WHERE id = 'bing-schedule-1'"""
        ).fetchone()
        event = db.execute(
            """SELECT action FROM tenant_audit_events
               WHERE action = 'integration.bing_webmaster.scheduled_synced'"""
        ).fetchone()
    report = json.loads(sync["report_json"])
    assert report["clicks"] == 7
    assert report["impressions"] == 70
    assert schedule["last_run_at"] == now.isoformat()
    assert schedule["last_error"] is None
    assert schedule["worker_id"] is None
    assert datetime.fromisoformat(schedule["next_run_at"]) > now
    assert event["action"] == "integration.bing_webmaster.scheduled_synced"


def test_bing_schedule_api_enforces_workspace_cap_and_disconnect_pauses(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TENANT_MAX_BING_SCHEDULES", "1")
    client = configured_client(tmp_path, monkeypatch)
    organization_id, user_id, session, cookies = create_browser_user(
        client, subject="bing-schedule-api", connected=True,
    )
    first = client.post(
        "/v1/integrations/bing-webmaster/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"site_url": "https://example.com/"},
    )
    assert first.status_code == 201
    assert first.json()["enabled"] is True
    updated = client.post(
        "/v1/integrations/bing-webmaster/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"site_url": "https://example.com/", "frequency_hours": 48},
    )
    assert updated.status_code == 201
    assert updated.json()["id"] == first.json()["id"]
    assert updated.json()["frequency_hours"] == 48
    limited = client.post(
        "/v1/integrations/bing-webmaster/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"site_url": "https://another.example/"},
    )
    assert limited.status_code == 429

    paused = client.post(
        f"/v1/integrations/bing-webmaster/schedules/{first.json()['id']}/pause",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert paused.status_code == 200
    second = client.post(
        "/v1/integrations/bing-webmaster/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"site_url": "https://another.example/"},
    )
    assert second.status_code == 201
    resume = client.post(
        f"/v1/integrations/bing-webmaster/schedules/{first.json()['id']}/resume",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert resume.status_code == 429
    deleted = client.delete(
        f"/v1/integrations/bing-webmaster/schedules/{second.json()['id']}",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert deleted.status_code == 204

    disconnected = client.delete(
        "/v1/integrations/bing-webmaster",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert disconnected.status_code == 200
    with api._connect(client.app.state.database_path) as db:
        rows = db.execute(
            "SELECT enabled, worker_id, lease_expires_at FROM bing_sync_schedules WHERE organization_id = ?",
            (organization_id,),
        ).fetchall()
    assert rows and all(row["enabled"] == 0 and row["worker_id"] is None for row in rows)




def test_bing_schedule_mutations_are_rate_limited_before_state_changes(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_BING_SCHEDULE_MUTATIONS_PER_HOUR", "2")
    client = configured_client(tmp_path, monkeypatch)
    organization_id, _, session, cookies = create_browser_user(
        client, subject="bing-schedule-mutation-limit", connected=True,
    )
    headers = {"X-CSRF-Token": session.csrf_token}
    created = client.post(
        "/v1/integrations/bing-webmaster/schedules",
        cookies=cookies, headers=headers,
        json={"site_url": "https://example.com/"},
    )
    assert created.status_code == 201
    schedule_id = created.json()["id"]

    paused = client.post(
        f"/v1/integrations/bing-webmaster/schedules/{schedule_id}/pause",
        cookies=cookies, headers=headers,
    )
    assert paused.status_code == 200
    blocked = client.post(
        f"/v1/integrations/bing-webmaster/schedules/{schedule_id}/resume",
        cookies=cookies, headers=headers,
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0

    with api._connect(client.app.state.database_path) as db:
        schedule = db.execute(
            "SELECT enabled FROM bing_sync_schedules WHERE id = ? AND organization_id = ?",
            (schedule_id, organization_id),
        ).fetchone()
        audit_count = db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ? AND action = 'integration.bing_webmaster.schedule_resumed'""",
            (organization_id,),
        ).fetchone()[0]
    assert schedule["enabled"] == 0
    assert audit_count == 0


def test_bing_site_listing_is_rate_limited_before_provider_request(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_BING_SITE_READS_PER_HOUR", "1")
    client = configured_client(tmp_path, monkeypatch)
    organization_id, _, _, cookies = create_browser_user(
        client, subject="bing-sites-rate-limit", connected=True,
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="bing-webmaster/sites/hour", limit=1, window_seconds=3600,
        )

    response = client.get(
        "/v1/integrations/bing-webmaster/sites",
        cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0



def test_bing_manual_sync_is_rate_limited_before_provider_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_BING_SYNCS_PER_HOUR", "1")
    client = configured_client(tmp_path, monkeypatch)
    _, _, session, cookies = create_browser_user(
        client, subject="bing-sync-rate-limit", connected=True,
    )
    calls = {"post": 0, "get": 0}

    def fake_post(url, **kwargs):
        calls["post"] += 1
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"access_token": "limited-bing-access"},
        )

    def fake_get(url, **kwargs):
        calls["get"] += 1
        if url.endswith("/GetUserSites"):
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"d": [{"Url": "https://example.com/"}]},
            )
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"d": []},
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(httpx, "get", fake_get)
    payload = {
        "site_url": "https://example.com/",
        "start_date": "2026-11-01",
        "end_date": "2026-11-30",
    }
    headers = {"X-CSRF-Token": session.csrf_token}
    first = client.post(
        "/v1/integrations/bing-webmaster/sync",
        cookies=cookies, headers=headers, json=payload,
    )
    assert first.status_code == 201
    calls_after_first = dict(calls)

    second = client.post(
        "/v1/integrations/bing-webmaster/sync",
        cookies=cookies, headers=headers, json=payload,
    )
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0
    assert calls == calls_after_first



def test_bing_disconnect_is_rate_limited_before_connection_or_audit_changes(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_BING_DISCONNECTS_PER_HOUR", "1")
    client = configured_client(tmp_path, monkeypatch)
    organization_id, _, session, cookies = create_browser_user(
        client, subject="bing-disconnect-rate-limit", connected=True,
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="bing-disconnect/hour", limit=1, window_seconds=3600,
        )

    blocked = client.delete(
        "/v1/integrations/bing-webmaster",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0

    with api._connect(client.app.state.database_path) as db:
        connection_count = db.execute(
            "SELECT COUNT(*) FROM bing_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone()[0]
        audit_count = db.execute(
            """SELECT COUNT(*) FROM tenant_audit_events
               WHERE organization_id = ?
                 AND action = 'integration.bing_webmaster.disconnected'""",
            (organization_id,),
        ).fetchone()[0]
    assert connection_count == 1
    assert audit_count == 0



def test_bing_status_is_rate_limited_before_connection_query(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_BING_STATUS_READS_PER_HOUR", "1")
    client = configured_client(tmp_path, monkeypatch)
    organization_id, _, _, cookies = create_browser_user(
        client, subject="bing-status-rate-limit", connected=True,
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="bing-webmaster/status-read/hour", limit=1, window_seconds=3600,
        )

    blocked = client.get(
        "/v1/integrations/bing-webmaster/status",
        cookies=cookies,
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0



def test_bing_oauth_connect_is_rate_limited_before_transaction_creation(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_BING_OAUTH_CONNECTS_PER_HOUR", "1")
    client = configured_client(tmp_path, monkeypatch)
    organization_id, _, _, cookies = create_browser_user(
        client, subject="bing-oauth-connect-rate-limit", connected=True,
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="bing-webmaster/oauth-connect/hour", limit=1, window_seconds=3600,
        )

    blocked = client.get("/integrations/bing-webmaster/connect", cookies=cookies)
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0



def test_bing_oauth_callback_is_rate_limited_before_state_validation(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_BING_OAUTH_CALLBACKS_PER_HOUR", "1")
    client = configured_client(tmp_path, monkeypatch)
    organization_id, _, _, cookies = create_browser_user(
        client, subject="bing-oauth-callback-rate-limit", connected=False,
    )
    with api._connect(client.app.state.database_path) as db:
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="bing-webmaster/oauth-callback/hour",
            limit=1, window_seconds=3600,
        )

    response = client.get(
        "/integrations/bing-webmaster/callback", cookies=cookies,
    )
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0



def test_bing_oauth_state_wrong_binding_does_not_invalidate_owner_state(tmp_path):
    import sqlite3

    db = sqlite3.connect(tmp_path / "bing-state-binding.sqlite3")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
    db.execute("CREATE TABLE users (id TEXT PRIMARY KEY)")
    db.execute("INSERT INTO organizations VALUES ('org-a')")
    db.execute("INSERT INTO users VALUES ('user-a')")
    initialize_bing_schema(db)
    transaction = create_bing_transaction(
        db, client_id="bing-client", redirect_uri=BING_REDIRECT,
        organization_id="org-a", user_id="user-a",
    )
    db.commit()

    assert consume_bing_transaction(
        db, state=transaction.state, organization_id="org-b", user_id="user-a",
    ) is False
    assert consume_bing_transaction(
        db, state=transaction.state, organization_id="org-a", user_id="user-a",
    ) is True


def test_bing_oauth_state_is_consumed_once_under_concurrency(tmp_path):
    import sqlite3

    database_path = tmp_path / "bing-concurrent-state.sqlite3"
    db = sqlite3.connect(database_path)
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
    db.execute("CREATE TABLE users (id TEXT PRIMARY KEY)")
    db.execute("INSERT INTO organizations VALUES ('org-a')")
    db.execute("INSERT INTO users VALUES ('user-a')")
    initialize_bing_schema(db)
    transaction = create_bing_transaction(
        db, client_id="bing-client", redirect_uri=BING_REDIRECT,
        organization_id="org-a", user_id="user-a",
    )
    db.commit()
    db.close()
    barrier = Barrier(2)

    def consume():
        connection = sqlite3.connect(database_path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            barrier.wait(timeout=5)
            return consume_bing_transaction(
                connection, state=transaction.state,
                organization_id="org-a", user_id="user-a",
            )
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: consume(), range(2)))

    assert sum(result is True for result in results) == 1


def test_bing_connect_requires_workspace_admin(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    organization_id, user_id, session, cookies = create_browser_user(
        client, subject="bing-member-connect", connected=False,
    )
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
            (organization_id, user_id),
        )
    response = client.get("/integrations/bing-webmaster/connect", cookies=cookies)
    assert response.status_code == 403


def test_bing_disconnect_requires_workspace_admin(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    organization_id, user_id, session, cookies = create_browser_user(
        client, subject="bing-member-disconnect", connected=True,
    )
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
            (organization_id, user_id),
        )
    response = client.delete(
        "/v1/integrations/bing-webmaster",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert response.status_code == 403
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM bing_connections WHERE organization_id = ?",
            (organization_id,),
        ).fetchone() is not None



def test_bing_callback_rejects_member_after_admin_demotion(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    organization_id, user_id, session, cookies = create_browser_user(
        client, subject="bing-callback-demoted-admin", connected=False,
    )
    login = client.get(
        "/integrations/bing-webmaster/connect",
        cookies=cookies,
    )
    assert login.status_code == 302
    state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
    callback_cookies = {**cookies, "rb_bing_state": state}
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
            (organization_id, user_id),
        )
    provider_calls = []
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: provider_calls.append(args))
    response = client.get(
        "/integrations/bing-webmaster/callback",
        params={"code": "authorization-code", "state": state},
        cookies=callback_cookies,
    )
    assert response.status_code == 403
    assert provider_calls == []
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT 1 FROM bing_oauth_transactions WHERE organization_id = ? AND user_id = ?",
            (organization_id, user_id),
        ).fetchone() is not None

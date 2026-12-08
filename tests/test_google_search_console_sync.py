import base64
import json
import secrets
from datetime import datetime, timedelta, timezone

import httpx
from fastapi.testclient import TestClient
from types import SimpleNamespace

from rankbridge import api
from rankbridge.google_search_console import save_gsc_connection
from rankbridge.browser_auth import create_browser_session
from rankbridge.tenancy import create_organization


API_KEY = "gsc-sync-test-key-with-at-least-24-chars"
ENCRYPTION_KEY = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def configured_client(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_COOKIE_SECURE", "false")
    monkeypatch.setenv("RANKBRIDGE_GSC_CLIENT_ID", "google-client-id")
    monkeypatch.setenv("RANKBRIDGE_GSC_CLIENT_SECRET", "google-client-secret")
    monkeypatch.setenv("RANKBRIDGE_GSC_REDIRECT_URI", "https://app.example.test/integrations/google-search-console/callback")
    monkeypatch.setenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", ENCRYPTION_KEY)
    application = api.create_app(
        api_key=API_KEY, database_path=str(tmp_path / "gsc-sync.sqlite3")
    )
    return TestClient(application)


def create_connected_session(client, subject="sync-user"):
    with api._connect(client.app.state.database_path) as db:
        organization_id, user_id = create_organization(
            db, name="Sync workspace", identity_provider="test-idp",
            external_subject=subject,
        )
        session, token = create_browser_session(
            db, user_id=user_id, organization_id=organization_id,
        )
        save_gsc_connection(
            db, organization_id=organization_id, user_id=user_id,
            refresh_token="stored-refresh-token", encryption_key=ENCRYPTION_KEY,
        )
    return organization_id, session, {"rb_session": token, "rb_csrf": session.csrf_token}


def test_gsc_sync_requires_owner_property_and_persists_tenant_snapshot(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    organization_id, session, cookies = create_connected_session(client)

    def fake_post(url, **kwargs):
        if url == "https://oauth2.googleapis.com/token":
            assert kwargs["data"]["grant_type"] == "refresh_token"
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"access_token": "fresh-access-token"},
            )
        assert url.endswith("/searchAnalytics/query")
        assert kwargs["headers"]["Authorization"] == "Bearer fresh-access-token"
        assert kwargs["json"]["dimensions"] == ["date", "query"]
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"rows": [
                {"keys": ["2026-11-01", "rankbridge"], "clicks": 10, "impressions": 100, "ctr": 0.1, "position": 2.0},
                {"keys": ["2026-11-02", "seo tool"], "clicks": 5, "impressions": 50, "ctr": 0.1, "position": 6.0},
            ]},
        )

    def fake_get(url, **kwargs):
        assert url.endswith("/sites")
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"siteEntry": [
                {"siteUrl": "https://example.com/", "permissionLevel": "siteOwner"}
            ]},
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(httpx, "get", fake_get)
    response = client.post(
        "/v1/integrations/google-search-console/sync",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/",
            "start_date": "2026-11-01",
            "end_date": "2026-11-30",
            "dimension": "query",
            "row_limit": 100,
        },
    )
    assert response.status_code == 201
    body = response.json()
    report = body["report"]
    assert body["organization_id"] == organization_id
    assert report["clicks"] == 15
    assert report["impressions"] == 150
    assert report["ctr"] == 0.1
    assert report["average_position"] == 10 / 3
    assert report["rows_returned"] == 2
    assert report["rows"][0]["query"] == "rankbridge"

    history = client.get(
        "/v1/integrations/google-search-console/syncs", cookies=cookies
    )
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["id"] == body["id"]


def test_gsc_sync_rejects_non_owner_property(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    _, session, cookies = create_connected_session(client, subject="non-owner")

    monkeypatch.setattr(
        httpx, "post",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"access_token": "fresh-access-token"},
        ),
    )
    monkeypatch.setattr(
        httpx, "get",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"siteEntry": [
                {"siteUrl": "https://example.com/", "permissionLevel": "siteFullUser"}
            ]},
        ),
    )
    response = client.post(
        "/v1/integrations/google-search-console/sync",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/",
            "start_date": "2026-11-01",
            "end_date": "2026-11-30",
        },
    )
    assert response.status_code == 403
    assert "owner-level" in response.json()["detail"]


def test_gsc_sync_validates_date_range_and_dimension(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    _, _, cookies = create_connected_session(client, subject="invalid-range")
    invalid = client.post(
        "/v1/integrations/google-search-console/sync",
        cookies=cookies,
        headers={"X-CSRF-Token": cookies["rb_csrf"]},
        json={
            "site_url": "https://example.com/",
            "start_date": "2026-12-01",
            "end_date": "2026-11-01",
            "dimension": "country",
        },
    )
    assert invalid.status_code == 422


def test_gsc_sync_history_is_organization_scoped(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    organization_a, _, cookies_a = create_connected_session(client, subject="history-a")
    _, _, cookies_b = create_connected_session(client, subject="history-b")
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            """INSERT INTO gsc_syncs
               (id, organization_id, site_url, start_date, end_date, dimension, report_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            ("sync-a", organization_a, "https://example.com/", "2026-11-01",
             "2026-11-30", "query", json.dumps({"clicks": 3}), "2026-12-01T00:00:00+00:00"),
        )
    response = client.get(
        "/v1/integrations/google-search-console/syncs", cookies=cookies_a
    )
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == ["sync-a"]
    assert client.get(
        "/v1/integrations/google-search-console/syncs", cookies=cookies_b
    ).json() == []


def test_gsc_period_comparison_returns_metric_deltas_and_previous_dates(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    _, session, cookies = create_connected_session(client, subject="compare-user")
    analytics_calls = []

    def fake_post(url, **kwargs):
        if url == "https://oauth2.googleapis.com/token":
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"access_token": "compare-access-token"},
            )
        analytics_calls.append(kwargs["json"])
        if kwargs["json"]["startDate"] == "2026-11-01":
            rows = [
                {"keys": ["rankbridge"], "clicks": 15, "impressions": 150, "position": 3.0},
            ]
        else:
            rows = [
                {"keys": ["rankbridge"], "clicks": 10, "impressions": 100, "position": 4.0},
            ]
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"rows": rows})

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(
        httpx, "get",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"siteEntry": [
                {"siteUrl": "https://example.com/", "permissionLevel": "siteOwner"}
            ]},
        ),
    )
    response = client.post(
        "/v1/integrations/google-search-console/compare",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/",
            "start_date": "2026-11-01",
            "end_date": "2026-11-30",
            "dimension": "query",
            "row_limit": 100,
        },
    )
    assert response.status_code == 200
    comparison = response.json()
    assert comparison["previous_period"]["start_date"] == "2026-10-02"
    assert comparison["previous_period"]["end_date"] == "2026-10-31"
    assert comparison["current_period"]["clicks"] == 15
    assert comparison["previous_period"]["clicks"] == 10
    assert comparison["changes"][0]["clicks_delta"] == 5
    assert comparison["changes"][0]["impressions_delta"] == 50
    assert comparison["changes"][0]["average_position_delta"] == -1
    assert len(analytics_calls) == 2


def test_gsc_comparison_limits_period_length(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    _, session, cookies = create_connected_session(client, subject="long-compare")
    response = client.post(
        "/v1/integrations/google-search-console/compare",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/",
            "start_date": "2026-01-01",
            "end_date": "2026-08-01",
            "dimension": "query",
        },
    )
    assert response.status_code == 422


def test_gsc_period_comparison_emits_conservative_review_signals(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    _, session, cookies = create_connected_session(client, subject="review-signals")
    def fake_post(url, **kwargs):
        if url == "https://oauth2.googleapis.com/token":
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"access_token": "review-access"},
            )
        if kwargs["json"]["startDate"] == "2026-11-01":
            rows = [
                {"keys": ["declining-query"], "clicks": 40, "impressions": 600, "position": 6.0},
                {"keys": ["new-query"], "clicks": 4, "impressions": 120, "position": 8.0},
            ]
        else:
            rows = [
                {"keys": ["declining-query"], "clicks": 100, "impressions": 1000, "position": 2.0},
                {"keys": ["disappeared-query"], "clicks": 15, "impressions": 200, "position": 5.0},
            ]
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"rows": rows})

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(
        httpx, "get",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"siteEntry": [
                {"siteUrl": "https://example.com/", "permissionLevel": "siteOwner"}
            ]},
        ),
    )
    response = client.post(
        "/v1/integrations/google-search-console/compare",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/",
            "start_date": "2026-11-01",
            "end_date": "2026-11-30",
            "dimension": "query",
            "row_limit": 100,
        },
    )
    assert response.status_code == 200
    comparison = response.json()
    signals = comparison["review_signals"]
    signal_types = {(signal["query"], signal["type"]) for signal in signals}
    assert ("declining-query", "impressions_decline") in signal_types
    assert ("declining-query", "clicks_decline") in signal_types
    assert ("declining-query", "ctr_decline") in signal_types
    assert ("declining-query", "average_position_worsened") in signal_types
    assert ("disappeared-query", "dimension_disappeared") in signal_types
    assert ("new-query", "new_visibility") in signal_types
    assert "not proof of a cause" in comparison["review_signal_note"]



def test_gsc_schedule_crud_and_scheduled_sync_worker(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    organization_id, session, cookies = create_connected_session(client, subject="scheduled-sync")

    created = client.post(
        "/v1/integrations/google-search-console/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/",
            "dimension": "query",
            "row_limit": 100,
            "lookback_days": 28,
            "frequency_hours": 24,
        },
    )
    assert created.status_code == 201
    schedule = created.json()
    assert schedule["enabled"] is True
    assert schedule["dimension"] == "query"
    assert schedule["lookback_days"] == 28

    listing = client.get(
        "/v1/integrations/google-search-console/schedules", cookies=cookies,
    )
    assert listing.status_code == 200
    assert len(listing.json()) == 1
    assert listing.json()[0]["id"] == schedule["id"]

    def fake_post(url, **kwargs):
        if url == "https://oauth2.googleapis.com/token":
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"access_token": "scheduled-access-token"},
            )
        assert url.endswith("/searchAnalytics/query")
        assert kwargs["headers"]["Authorization"] == "Bearer scheduled-access-token"
        assert kwargs["json"]["dimensions"] == ["date", "query"]
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"rows": [
                {"keys": ["2026-12-01", "rankbridge"], "clicks": 7,
                 "impressions": 70, "ctr": 0.1, "position": 3.0},
            ]},
        )

    def fake_get(url, **kwargs):
        assert url.endswith("/sites")
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"siteEntry": [
                {"siteUrl": "https://example.com/", "permissionLevel": "siteOwner"}
            ]},
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(httpx, "get", fake_get)
    from rankbridge.gsc_scheduler import process_due_gsc_schedules
    now = datetime.now(timezone.utc) + timedelta(minutes=1)
    attempted = process_due_gsc_schedules(
        client.app.state.database_path, worker_id="scheduled-worker", now=now,
    )
    assert attempted == 1

    with api._connect(client.app.state.database_path) as db:
        sync = db.execute(
            "SELECT organization_id, site_url, report_json FROM gsc_syncs"
        ).fetchone()
        stored_schedule = db.execute(
            "SELECT enabled, last_run_at, next_run_at, last_error, worker_id "
            "FROM gsc_sync_schedules WHERE id = ?",
            (schedule["id"],),
        ).fetchone()
        event = db.execute(
            """SELECT action, resource_type FROM tenant_audit_events
               WHERE action = 'integration.google_search_console.scheduled_synced'"""
        ).fetchone()
    assert sync["organization_id"] == organization_id
    assert sync["site_url"] == "https://example.com/"
    assert json.loads(sync["report_json"])["clicks"] == 7
    assert stored_schedule["enabled"] == 1
    assert stored_schedule["last_run_at"] is not None
    assert stored_schedule["last_error"] is None
    assert stored_schedule["worker_id"] is None
    assert event["resource_type"] == "gsc_sync"

    paused = client.post(
        f"/v1/integrations/google-search-console/schedules/{schedule['id']}/pause",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert paused.status_code == 200
    assert paused.json()["enabled"] is False
    resumed = client.post(
        f"/v1/integrations/google-search-console/schedules/{schedule['id']}/resume",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert resumed.status_code == 200
    assert resumed.json()["enabled"] is True
    deleted = client.delete(
        f"/v1/integrations/google-search-console/schedules/{schedule['id']}",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert deleted.status_code == 204


def test_gsc_disconnect_pauses_schedules(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    organization_id, session, cookies = create_connected_session(client, subject="disconnect-schedule")
    created = client.post(
        "/v1/integrations/google-search-console/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"site_url": "https://example.com/"},
    )
    assert created.status_code == 201
    schedule_id = created.json()["id"]
    monkeypatch.setattr(
        httpx, "post",
        lambda url, **kwargs: SimpleNamespace(raise_for_status=lambda: None),
    )
    disconnected = client.delete(
        "/v1/integrations/google-search-console",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert disconnected.status_code == 200
    with api._connect(client.app.state.database_path) as db:
        row = db.execute(
            "SELECT enabled, last_error FROM gsc_sync_schedules WHERE id = ?",
            (schedule_id,),
        ).fetchone()
    assert row["enabled"] == 0
    assert row["last_error"] == "Google Search Console disconnected."



def test_gsc_schedule_limit_is_tenant_scoped_and_updates_existing_schedule(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_TENANT_MAX_GSC_SCHEDULES", "1")
    client = configured_client(tmp_path, monkeypatch)
    _, session, cookies = create_connected_session(client, subject="schedule-limit")
    first = client.post(
        "/v1/integrations/google-search-console/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"site_url": "https://example.com/", "dimension": "query"},
    )
    assert first.status_code == 201
    updated = client.post(
        "/v1/integrations/google-search-console/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={
            "site_url": "https://example.com/", "dimension": "query",
            "frequency_hours": 48,
        },
    )
    assert updated.status_code == 201
    assert updated.json()["id"] == first.json()["id"]
    assert updated.json()["frequency_hours"] == 48
    limited = client.post(
        "/v1/integrations/google-search-console/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"site_url": "https://another.example/", "dimension": "page"},
    )
    assert limited.status_code == 429

    paused = client.post(
        f"/v1/integrations/google-search-console/schedules/{first.json()['id']}/pause",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert paused.status_code == 200
    second = client.post(
        "/v1/integrations/google-search-console/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"site_url": "https://another.example/", "dimension": "page"},
    )
    assert second.status_code == 201
    resume_over_limit = client.post(
        f"/v1/integrations/google-search-console/schedules/{first.json()['id']}/resume",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert resume_over_limit.status_code == 429



def test_scheduled_gsc_sync_revalidates_owner_access_and_retries_safely(tmp_path, monkeypatch):
    client = configured_client(tmp_path, monkeypatch)
    _, session, cookies = create_connected_session(client, subject="scheduled-non-owner")
    created = client.post(
        "/v1/integrations/google-search-console/schedules",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"site_url": "https://example.com/"},
    )
    assert created.status_code == 201
    schedule_id = created.json()["id"]

    monkeypatch.setattr(
        httpx, "post",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"access_token": "scheduled-access-token"},
        ),
    )
    monkeypatch.setattr(
        httpx, "get",
        lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"siteEntry": [
                {"siteUrl": "https://example.com/", "permissionLevel": "siteFullUser"}
            ]},
        ),
    )
    from rankbridge.gsc_scheduler import process_due_gsc_schedules
    now = datetime.now(timezone.utc) + timedelta(minutes=1)
    assert process_due_gsc_schedules(
        client.app.state.database_path, worker_id="non-owner-worker", now=now,
    ) == 1
    with api._connect(client.app.state.database_path) as db:
        sync_count = db.execute("SELECT COUNT(*) FROM gsc_syncs").fetchone()[0]
        schedule = db.execute(
            "SELECT last_error, worker_id, next_run_at FROM gsc_sync_schedules WHERE id = ?",
            (schedule_id,),
        ).fetchone()
    assert sync_count == 0
    assert schedule["last_error"] == (
        "Scheduled Search Console sync failed; check property access and integration settings."
    )
    assert schedule["worker_id"] is None
    assert datetime.fromisoformat(schedule["next_run_at"]) > now


def test_gsc_manual_sync_is_rate_limited_before_provider_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_GSC_SYNCS_PER_HOUR", "1")
    client = configured_client(tmp_path, monkeypatch)
    _, session, cookies = create_connected_session(client, subject="gsc-sync-rate-limit")
    calls = {"post": 0, "get": 0}

    def fake_post(url, **kwargs):
        calls["post"] += 1
        if url == "https://oauth2.googleapis.com/token":
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"access_token": "limited-access-token"},
            )
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"rows": []},
        )

    def fake_get(url, **kwargs):
        calls["get"] += 1
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"siteEntry": [
                {"siteUrl": "https://example.com/", "permissionLevel": "siteOwner"}
            ]},
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(httpx, "get", fake_get)
    payload = {
        "site_url": "https://example.com/",
        "start_date": "2026-11-01",
        "end_date": "2026-11-30",
        "dimension": "query",
        "row_limit": 100,
    }
    headers = {"X-CSRF-Token": session.csrf_token}
    first = client.post(
        "/v1/integrations/google-search-console/sync",
        cookies=cookies, headers=headers, json=payload,
    )
    assert first.status_code == 201
    calls_after_first = dict(calls)

    second = client.post(
        "/v1/integrations/google-search-console/sync",
        cookies=cookies, headers=headers, json=payload,
    )
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0
    assert calls == calls_after_first



def test_gsc_period_comparison_is_rate_limited_before_provider_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_GSC_COMPARISONS_PER_HOUR", "1")
    client = configured_client(tmp_path, monkeypatch)
    _, session, cookies = create_connected_session(client, subject="gsc-compare-rate-limit")
    calls = {"post": 0, "get": 0}

    def fake_post(url, **kwargs):
        calls["post"] += 1
        if url == "https://oauth2.googleapis.com/token":
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"access_token": "limited-compare-access"},
            )
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"rows": []},
        )

    def fake_get(url, **kwargs):
        calls["get"] += 1
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"siteEntry": [
                {"siteUrl": "https://example.com/", "permissionLevel": "siteOwner"}
            ]},
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(httpx, "get", fake_get)
    payload = {
        "site_url": "https://example.com/",
        "start_date": "2026-11-01",
        "end_date": "2026-11-30",
        "dimension": "query",
        "row_limit": 100,
    }
    headers = {"X-CSRF-Token": session.csrf_token}
    first = client.post(
        "/v1/integrations/google-search-console/compare",
        cookies=cookies, headers=headers, json=payload,
    )
    assert first.status_code == 200
    calls_after_first = dict(calls)

    second = client.post(
        "/v1/integrations/google-search-console/compare",
        cookies=cookies, headers=headers, json=payload,
    )
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0
    assert calls == calls_after_first

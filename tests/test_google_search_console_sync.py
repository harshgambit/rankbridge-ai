import base64
import json
import secrets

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

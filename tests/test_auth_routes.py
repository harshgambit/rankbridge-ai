import os

import pytest
from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.browser_auth import create_browser_session
from rankbridge.tenancy import create_organization


API_KEY = "auth-route-test-key-with-at-least-24-chars"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "validate_public_url", lambda value: value)
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "auth-routes.sqlite3"),
    )
    return TestClient(application)



def test_invalid_bearer_credentials_are_rate_limited_by_client_ip(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", "1")

    first = client.get("/v1/projects", headers={"Authorization": "Bearer invalid-api-key"})
    assert first.status_code == 401

    limited = client.get("/v1/projects", headers={"Authorization": "Bearer another-invalid-key"})
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0


def test_valid_bearer_credentials_are_not_charged_to_auth_failure_limit(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", "1")

    response = client.get("/v1/projects", headers={"Authorization": f"Bearer {API_KEY}"})
    assert response.status_code == 200

    failed = client.get("/v1/projects", headers={"Authorization": "Bearer invalid-api-key"})
    assert failed.status_code == 401

def test_login_is_disabled_until_oidc_is_configured(client, monkeypatch):
    for key in (
        "RANKBRIDGE_OIDC_ISSUER", "RANKBRIDGE_OIDC_AUDIENCE",
        "RANKBRIDGE_OIDC_JWKS_URI", "RANKBRIDGE_OIDC_AUTHORIZATION_ENDPOINT",
        "RANKBRIDGE_OIDC_TOKEN_ENDPOINT", "RANKBRIDGE_OIDC_CLIENT_ID",
        "RANKBRIDGE_OIDC_CLIENT_SECRET", "RANKBRIDGE_OIDC_REDIRECT_URI",
    ):
        monkeypatch.delenv(key, raising=False)
    response = client.get("/auth/login")
    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]


def test_login_rejects_non_https_oidc_configuration(client, monkeypatch):
    values = {
        "RANKBRIDGE_OIDC_ISSUER": "https://issuer.example.test/",
        "RANKBRIDGE_OIDC_AUDIENCE": "rankbridge",
        "RANKBRIDGE_OIDC_JWKS_URI": "https://issuer.example.test/jwks",
        "RANKBRIDGE_OIDC_AUTHORIZATION_ENDPOINT": "http://issuer.example.test/authorize",
        "RANKBRIDGE_OIDC_TOKEN_ENDPOINT": "https://issuer.example.test/token",
        "RANKBRIDGE_OIDC_CLIENT_ID": "client",
        "RANKBRIDGE_OIDC_CLIENT_SECRET": "secret",
        "RANKBRIDGE_OIDC_REDIRECT_URI": "https://app.example.test/auth/callback",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    response = client.get("/auth/login")
    assert response.status_code == 503
    assert "HTTPS" in response.json()["detail"]


def test_oidc_login_is_rate_limited_per_client_ip(client, monkeypatch):
    values = {
        "RANKBRIDGE_OIDC_ISSUER": "https://issuer.example.test/",
        "RANKBRIDGE_OIDC_AUDIENCE": "rankbridge",
        "RANKBRIDGE_OIDC_JWKS_URI": "https://issuer.example.test/jwks",
        "RANKBRIDGE_OIDC_AUTHORIZATION_ENDPOINT": "https://issuer.example.test/authorize",
        "RANKBRIDGE_OIDC_TOKEN_ENDPOINT": "https://issuer.example.test/token",
        "RANKBRIDGE_OIDC_CLIENT_ID": "rankbridge-client",
        "RANKBRIDGE_OIDC_CLIENT_SECRET": "test-secret",
        "RANKBRIDGE_OIDC_REDIRECT_URI": "https://app.example.test/auth/callback",
        "RANKBRIDGE_OIDC_LOGIN_RATE_LIMIT_PER_MINUTE": "1",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)

    first = client.get("/auth/login", follow_redirects=False)
    assert first.status_code == 302
    limited = client.get("/auth/login", follow_redirects=False)
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0


def test_oidc_callback_is_rate_limited_even_for_invalid_requests(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_OIDC_CALLBACK_RATE_LIMIT_PER_MINUTE", "1")
    first = client.get("/auth/callback")
    assert first.status_code == 400
    limited = client.get("/auth/callback")
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0


def create_session(client):
    with api._connect(client.app.state.database_path) as db:
        org_id, user_id = create_organization(
            db, name="Auth Test", identity_provider="test-idp",
            external_subject="auth-user",
        )
        session, token = create_browser_session(
            db, user_id=user_id, organization_id=org_id,
        )
    return session, token


def test_me_missing_session_is_rate_limited_by_client_ip(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", "1")

    first = client.get("/auth/me")
    assert first.status_code == 401

    limited = client.get("/auth/me")
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0


def test_logout_missing_session_is_rate_limited_by_client_ip(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AUTH_FAILURES_PER_MINUTE", "1")

    first = client.post("/auth/logout")
    assert first.status_code == 401

    limited = client.post("/auth/logout")
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0


def test_me_requires_valid_browser_session_and_returns_csrf(client):
    session, token = create_session(client)
    cookies = {"rb_session": token, "rb_csrf": session.csrf_token}
    response = client.get("/auth/me", cookies=cookies)
    assert response.status_code == 200
    assert response.json()["user_id"] == session.user_id
    assert response.json()["organization_id"] == session.organization_id
    assert response.json()["csrf_token"] == session.csrf_token


def test_logout_requires_csrf_and_revokes_session(client):
    session, token = create_session(client)
    cookies = {"rb_session": token, "rb_csrf": session.csrf_token}

    denied = client.post("/auth/logout", cookies=cookies, headers={"X-CSRF-Token": "wrong"})
    assert denied.status_code == 403

    logged_out = client.post(
        "/auth/logout", cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert logged_out.status_code == 200
    assert logged_out.json() == {"logged_out": True}
    assert client.get("/auth/me", cookies=cookies).status_code == 401


def test_callback_rejects_missing_or_mismatched_state(client):
    assert client.get("/auth/callback?code=abc&state=xyz").status_code == 400
    response = client.get(
        "/auth/callback?code=abc&state=xyz",
        cookies={"rb_oidc_state": "different-state"},
    )
    assert response.status_code == 400


@pytest.mark.parametrize(
    ("email_verified", "expected_email"),
    [(True, "new-user@example.test"), (False, None)],
)
def test_oidc_login_callback_creates_session_and_personal_workspace(
    client, monkeypatch, email_verified, expected_email,
):
    from types import SimpleNamespace
    from rankbridge.oidc import OIDCIdentity
    import httpx
    import rankbridge.oidc as oidc

    settings = {
        "RANKBRIDGE_OIDC_ISSUER": "https://issuer.example.test/",
        "RANKBRIDGE_OIDC_AUDIENCE": "rankbridge-client",
        "RANKBRIDGE_OIDC_JWKS_URI": "https://issuer.example.test/jwks",
        "RANKBRIDGE_OIDC_AUTHORIZATION_ENDPOINT": "https://issuer.example.test/authorize",
        "RANKBRIDGE_OIDC_TOKEN_ENDPOINT": "https://issuer.example.test/token",
        "RANKBRIDGE_OIDC_CLIENT_ID": "rankbridge-client",
        "RANKBRIDGE_OIDC_CLIENT_SECRET": "test-client-secret",
        "RANKBRIDGE_OIDC_REDIRECT_URI": "https://app.example.test/auth/callback",
        "RANKBRIDGE_COOKIE_SECURE": "false",
    }
    for key, value in settings.items():
        monkeypatch.setenv(key, value)

    def fake_post(url, **kwargs):
        assert url == settings["RANKBRIDGE_OIDC_TOKEN_ENDPOINT"]
        assert kwargs["data"]["grant_type"] == "authorization_code"
        assert kwargs["data"]["code_verifier"]
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"id_token": "signed-id-token"},
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(
        oidc, "verify_id_token",
        lambda token, config, expected_nonce: OIDCIdentity(
            issuer=config.issuer, subject="new-user-subject",
            email="new-user@example.test", email_verified=email_verified, name="New User",
        ),
    )

    login = client.get("/auth/login", follow_redirects=False)
    assert login.status_code == 302
    assert login.headers["location"].startswith(settings["RANKBRIDGE_OIDC_AUTHORIZATION_ENDPOINT"])
    state_cookie = login.cookies["rb_oidc_state"]
    from urllib.parse import parse_qs, urlparse
    state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
    assert state == state_cookie

    callback = client.get(
        "/auth/callback", params={"code": "authorization-code", "state": state},
        cookies={"rb_oidc_state": state}, follow_redirects=False,
    )
    assert callback.status_code == 303
    assert callback.headers["location"] == "/dashboard"
    assert "rb_session" in callback.cookies
    assert "httponly" in callback.headers["set-cookie"].lower()

    me = client.get("/auth/me", cookies=callback.cookies)
    assert me.status_code == 200
    assert me.json()["email"] == expected_email
    assert me.json()["role"] == "owner"

    replay = client.get(
        "/auth/callback", params={"code": "authorization-code", "state": state},
        cookies={"rb_oidc_state": state},
    )
    assert replay.status_code == 400

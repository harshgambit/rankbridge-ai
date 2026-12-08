import pytest
from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.tenancy import create_organization, create_tenant_api_key


OPERATOR_KEY = "operator-mode-test-key-with-at-least-24-chars"


def test_disabling_operator_key_preserves_tenant_authentication(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_OPERATOR_KEY_ENABLED", "false")
    app = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "operator-disabled.sqlite3"),
    )

    with TestClient(app) as client:
        rejected = client.get(
            "/v1/projects",
            headers={"Authorization": f"Bearer {OPERATOR_KEY}"},
        )
        assert rejected.status_code == 401

        with api._connect(client.app.state.database_path) as db:
            organization_id, _ = create_organization(
                db,
                name="Hosted workspace",
                identity_provider="test",
                external_subject="hosted-owner",
            )
            _, tenant_key = create_tenant_api_key(
                db,
                organization_id=organization_id,
                name="workspace-read",
                scopes={"projects:read"},
            )

        accepted = client.get(
            "/v1/projects",
            headers={"Authorization": f"Bearer {tenant_key}"},
        )
        assert accepted.status_code == 200


def test_operator_key_disabled_mode_does_not_require_a_configured_key(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_OPERATOR_KEY_ENABLED", "false")
    monkeypatch.delenv("RANKBRIDGE_API_KEY", raising=False)
    app = api.create_app(database_path=str(tmp_path / "no-operator-key.sqlite3"))

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/v1/projects").status_code == 401


def test_operator_key_enabled_setting_must_be_boolean(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_OPERATOR_KEY_ENABLED", "sometimes")
    with pytest.raises(RuntimeError, match="must be a boolean"):
        api.create_app(
            api_key=OPERATOR_KEY,
            database_path=str(tmp_path / "invalid-operator-setting.sqlite3"),
        )

import pytest
from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.tenancy import create_organization, create_tenant_api_key


OPERATOR_KEY = "visibility-api-test-key-with-24-chars"
CSV = (
    "Top queries,Clicks,Impressions,CTR,Position\n"
    "rankbridge,10,100,10%,2\n"
    "seo audit,5,50,10%,6\n"
)


@pytest.fixture
def client(tmp_path, monkeypatch):
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "visibility-api.sqlite3"),
    )
    return TestClient(application)


def tenant_headers(client, subject, scopes=("audits:read", "audits:write")):
    with api._connect(client.app.state.database_path) as db:
        organization_id, _ = create_organization(
            db, name=f"Workspace {subject}",
            identity_provider="test-issuer", external_subject=subject,
        )
        _, token = create_tenant_api_key(
            db, organization_id=organization_id, name="test",
            scopes=scopes,
        )
    return {"Authorization": f"Bearer {token}"}, organization_id


def test_operator_can_import_list_and_retrieve_visibility_csv(client):
    headers = {"Authorization": f"Bearer {OPERATOR_KEY}"}
    imported = client.post(
        "/v1/visibility/import",
        headers=headers,
        json={"csv_text": CSV, "source_name": "gsc-export.csv"},
    )
    assert imported.status_code == 201
    result = imported.json()
    assert result["report"]["clicks"] == 15
    assert result["report"]["impressions"] == 150
    assert result["report"]["average_position"] == pytest.approx(10 / 3)
    assert result["report"]["dimension"] == "query"

    listing = client.get("/v1/visibility", headers=headers)
    assert listing.status_code == 200
    assert listing.json()[0]["id"] == result["id"]

    detail = client.get(f"/v1/visibility/{result['id']}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["report"]["rows_imported"] == 2


def test_visibility_imports_are_isolated_between_tenants(client):
    headers_a, organization_a = tenant_headers(client, "visibility-a")
    headers_b, organization_b = tenant_headers(client, "visibility-b")

    imported = client.post(
        "/v1/visibility/import",
        headers=headers_a,
        json={"csv_text": CSV},
    )
    assert imported.status_code == 201
    import_id = imported.json()["id"]
    assert imported.json()["organization_id"] == organization_a

    visible = client.get("/v1/visibility", headers=headers_a)
    assert [item["id"] for item in visible.json()] == [import_id]
    assert client.get("/v1/visibility", headers=headers_b).json() == []
    assert client.get(f"/v1/visibility/{import_id}", headers=headers_b).status_code == 404
    assert organization_a != organization_b


def test_visibility_routes_enforce_read_and_write_scopes(client):
    read_only, _ = tenant_headers(client, "visibility-read-only", scopes=("audits:read",))
    write_only, _ = tenant_headers(client, "visibility-write-only", scopes=("audits:write",))

    assert client.post(
        "/v1/visibility/import", headers=read_only, json={"csv_text": CSV}
    ).status_code == 403
    created = client.post(
        "/v1/visibility/import", headers=write_only, json={"csv_text": CSV}
    )
    assert created.status_code == 201
    assert client.get("/v1/visibility", headers=write_only).status_code == 403


def test_invalid_and_oversized_csv_are_rejected(client):
    headers = {"Authorization": f"Bearer {OPERATOR_KEY}"}
    invalid = client.post(
        "/v1/visibility/import",
        headers=headers,
        json={"csv_text": "Clicks,Impressions,Position\n1,10,2\n"},
    )
    assert invalid.status_code == 422

    oversized = client.post(
        "/v1/visibility/import",
        headers=headers,
        json={"csv_text": "x" * 1_000_001},
    )
    assert oversized.status_code == 422


def test_source_name_must_be_a_plain_filename(client):
    headers = {"Authorization": f"Bearer {OPERATOR_KEY}"}
    response = client.post(
        "/v1/visibility/import",
        headers=headers,
        json={"csv_text": CSV, "source_name": "../private.csv"},
    )
    assert response.status_code == 422


def test_visibility_import_requires_authentication(client):
    assert client.post(
        "/v1/visibility/import", json={"csv_text": CSV}
    ).status_code == 401


def test_visibility_import_attempts_are_rate_limited_per_organization(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("RANKBRIDGE_OPERATOR_API_RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("RANKBRIDGE_VISIBILITY_IMPORTS_PER_HOUR", "1")
    application = api.create_app(
        api_key=OPERATOR_KEY,
        database_path=str(tmp_path / "visibility-import-quota.sqlite3"),
    )

    with TestClient(application) as limited_client:
        headers = {"Authorization": f"Bearer {OPERATOR_KEY}"}
        first = limited_client.post(
            "/v1/visibility/import",
            headers=headers,
            json={"csv_text": CSV, "source_name": "first.csv"},
        )
        assert first.status_code == 201

        second = limited_client.post(
            "/v1/visibility/import",
            headers=headers,
            json={"csv_text": CSV, "source_name": "second.csv"},
        )
        assert second.status_code == 429
        assert int(second.headers["Retry-After"]) > 0

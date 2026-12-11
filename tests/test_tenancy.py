import sqlite3

import pytest

import rankbridge.tenancy as tenancy
from rankbridge.tenancy import (
    authenticate_tenant_api_key,
    create_organization,
    create_tenant_api_key,
    initialize_tenant_schema,
    project_belongs_to_organization,
    revoke_tenant_api_key,
)


@pytest.fixture
def db(tmp_path):
    connection = sqlite3.connect(tmp_path / "tenant.sqlite3")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript("""
        CREATE TABLE projects (
            id TEXT PRIMARY KEY, name TEXT NOT NULL,
            base_url TEXT NOT NULL, created_at TEXT NOT NULL
        );
    """)
    initialize_tenant_schema(connection)
    yield connection
    connection.close()


def create_org(db, subject):
    return create_organization(
        db, name="Acme", identity_provider="oidc-test",
        external_subject=subject, email="owner@example.com",
    )


def test_schema_migration_is_idempotent_and_preserves_legacy_projects(db):
    db.execute(
        "INSERT INTO projects (id, name, base_url, created_at) "
        "VALUES ('legacy', 'Legacy', 'https://example.com', 'now')"
    )
    initialize_tenant_schema(db)
    row = db.execute("SELECT organization_id FROM projects WHERE id='legacy'").fetchone()
    assert row["organization_id"] is None


def test_organization_creation_adds_owner_membership(db):
    org_id, user_id = create_org(db, "subject-1")
    row = db.execute(
        "SELECT role FROM memberships WHERE organization_id=? AND user_id=?",
        (org_id, user_id),
    ).fetchone()
    assert row["role"] == "owner"


def test_api_key_is_hashed_scoped_and_authenticates(db):
    org_id, _ = create_org(db, "subject-2")
    key_id, raw_key = create_tenant_api_key(
        db, organization_id=org_id, name="CI", scopes=["audits:read", "projects:read"]
    )
    stored = db.execute(
        "SELECT secret_hash FROM tenant_api_keys WHERE id=?", (key_id,)
    ).fetchone()["secret_hash"]
    assert raw_key.split(".", 1)[1] not in stored
    auth = authenticate_tenant_api_key(db, raw_key)
    assert auth.organization_id == org_id
    assert auth.key_id == key_id
    assert auth.scopes == {"audits:read", "projects:read"}
    assert authenticate_tenant_api_key(db, raw_key + "wrong") is None


def test_revoked_and_expired_keys_are_rejected(db):
    org_id, _ = create_org(db, "subject-3")
    expired_id, expired = create_tenant_api_key(
        db, organization_id=org_id, name="Expired", scopes=["projects:read"],
        expires_at="2000-01-01T00:00:00+00:00",
    )
    assert authenticate_tenant_api_key(db, expired) is None
    key_id, key = create_tenant_api_key(
        db, organization_id=org_id, name="Revoked", scopes=["projects:read"]
    )
    assert revoke_tenant_api_key(db, organization_id=org_id, key_id=key_id)
    assert not revoke_tenant_api_key(db, organization_id=org_id, key_id=key_id)
    assert authenticate_tenant_api_key(db, key) is None
    assert not revoke_tenant_api_key(db, organization_id="other-org", key_id=expired_id)


def test_api_key_revoked_during_authentication_is_rejected(db, monkeypatch):
    org_id, _ = create_org(db, "subject-revocation-race")
    key_id, raw_key = create_tenant_api_key(
        db, organization_id=org_id, name="Race", scopes=["projects:read"]
    )
    original_compare = tenancy.hmac.compare_digest

    def revoke_after_lookup(stored_hash, supplied_hash):
        assert revoke_tenant_api_key(db, organization_id=org_id, key_id=key_id)
        return original_compare(stored_hash, supplied_hash)

    monkeypatch.setattr(tenancy.hmac, "compare_digest", revoke_after_lookup)
    assert authenticate_tenant_api_key(db, raw_key) is None


def test_invalid_scopes_and_unknown_organizations_are_rejected(db):
    with pytest.raises(ValueError):
        create_tenant_api_key(
            db, organization_id="missing", name="bad", scopes=["admin:*"]
        )
    org_id, _ = create_org(db, "subject-4")
    with pytest.raises(ValueError):
        create_tenant_api_key(
            db, organization_id=org_id, name="bad", scopes=["admin:*"]
        )


def test_project_scope_check_does_not_cross_tenant_boundaries(db):
    org_a, _ = create_org(db, "subject-a")
    org_b, _ = create_org(db, "subject-b")
    db.execute(
        "INSERT INTO projects (id,name,base_url,created_at,organization_id) "
        "VALUES ('p-a','Site','https://example.com','now',?)", (org_a,)
    )
    assert project_belongs_to_organization(db, project_id="p-a", organization_id=org_a)
    assert not project_belongs_to_organization(db, project_id="p-a", organization_id=org_b)

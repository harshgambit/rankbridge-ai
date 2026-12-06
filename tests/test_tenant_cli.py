import sqlite3

from typer.testing import CliRunner

from rankbridge.cli import app
from rankbridge.tenancy import authenticate_tenant_api_key

runner = CliRunner()


def test_tenant_create_provisions_org_and_prints_key_once(tmp_path):
    database = tmp_path / "rankbridge.sqlite3"
    result = runner.invoke(app, [
        "tenant-create", "--name", "Acme",
        "--identity-provider", "https://id.example.test/",
        "--external-subject", "verified-subject-1",
        "--email", "owner@example.test",
        "--database", str(database),
    ])

    assert result.exit_code == 0, result.output
    assert "Organization created:" in result.output
    assert "Copy this API key now" in result.output
    raw_key = next(line for line in result.output.splitlines() if line.startswith("rb_live_"))

    db = sqlite3.connect(database)
    db.row_factory = sqlite3.Row
    try:
        auth = authenticate_tenant_api_key(db, raw_key)
        assert auth is not None
        assert auth.scopes == {
            "projects:read", "projects:write", "audits:read", "audits:write"
        }
        assert db.execute("SELECT COUNT(*) FROM memberships WHERE role='owner'").fetchone()[0] == 1
    finally:
        db.close()


def test_tenant_key_revoke_requires_matching_organization(tmp_path):
    database = tmp_path / "rankbridge.sqlite3"
    created = runner.invoke(app, [
        "tenant-create", "--name", "Acme",
        "--identity-provider", "https://id.example.test/",
        "--external-subject", "verified-subject-2",
        "--database", str(database),
    ])
    assert created.exit_code == 0, created.output
    output_lines = created.output.splitlines()
    organization_id = next(line.split(": ", 1)[1] for line in output_lines if line.startswith("Organization created:"))
    key_id = next(line.split(": ", 1)[1] for line in output_lines if line.startswith("API key ID:"))

    wrong_org = runner.invoke(app, [
        "tenant-key-revoke", "--organization-id", "not-the-org",
        "--key-id", key_id, "--database", str(database),
    ])
    assert wrong_org.exit_code != 0

    revoked = runner.invoke(app, [
        "tenant-key-revoke", "--organization-id", organization_id,
        "--key-id", key_id, "--database", str(database),
    ])
    assert revoked.exit_code == 0, revoked.output
    assert "Revoked tenant API key" in revoked.output

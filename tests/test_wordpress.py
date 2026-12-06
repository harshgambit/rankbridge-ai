import base64
import secrets
import sqlite3

import pytest

from rankbridge.wordpress import (
    decrypt_application_password,
    disconnect_wordpress,
    encrypt_application_password,
    get_wordpress_connection,
    get_wordpress_connection_metadata,
    initialize_wordpress_schema,
    acquire_wordpress_post_lock,
    mark_wordpress_post_lock_needs_reconciliation,
    normalize_wordpress_site_url,
    release_wordpress_post_lock,
    save_wordpress_connection,
)


KEY = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def test_wordpress_site_url_requires_https_site_root():
    assert normalize_wordpress_site_url("https://example.com/") == "https://example.com"
    assert normalize_wordpress_site_url("https://example.com/blog/") == "https://example.com/blog"
    with pytest.raises(ValueError, match="HTTPS"):
        normalize_wordpress_site_url("http://example.com")
    with pytest.raises(ValueError, match="REST API URL"):
        normalize_wordpress_site_url("https://example.com/wp-json/wp/v2")


def test_wordpress_application_password_encryption_is_tenant_and_site_bound():
    ciphertext = encrypt_application_password("wp-app-password", KEY, "org-a", "https://example.com")
    assert ciphertext != b"wp-app-password"
    assert decrypt_application_password(
        ciphertext, KEY, "org-a", "https://example.com"
    ) == "wp-app-password"
    with pytest.raises(Exception):
        decrypt_application_password(ciphertext, KEY, "org-b", "https://example.com")
    with pytest.raises(Exception):
        decrypt_application_password(ciphertext, KEY, "org-a", "https://other.example")


def test_wordpress_connection_storage_and_disconnect():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    initialize_wordpress_schema(db)
    save_wordpress_connection(
        db, organization_id="org-a", site_url="https://example.com",
        username="reviewer", application_password="wp-app-password",
        wp_user_id=42, wp_user_name="Reviewer", roles=["subscriber"],
        capabilities={"read": True}, encryption_key=KEY,
    )
    row = db.execute(
        "SELECT encrypted_application_password FROM wordpress_connections"
    ).fetchone()
    assert b"wp-app-password" not in row[0]
    connection = get_wordpress_connection(
        db, organization_id="org-a", encryption_key=KEY,
    )
    assert connection.application_password == "wp-app-password"
    metadata = get_wordpress_connection_metadata(db, organization_id="org-a")
    assert metadata["write_capable"] is False
    assert metadata["wp_user_id"] == 42
    assert disconnect_wordpress(db, organization_id="org-a") is True
    assert get_wordpress_connection_metadata(db, organization_id="org-a") is None
    assert disconnect_wordpress(db, organization_id="org-a") is False


def test_wordpress_connection_persists_explicit_write_enabled_flag():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    initialize_wordpress_schema(db)
    save_wordpress_connection(
        db, organization_id="org-writer", site_url="https://example.com",
        username="publisher", application_password="restricted-writer-password",
        wp_user_id=9, wp_user_name="Restricted Writer", roles=["custom_seo_editor"],
        capabilities={"read": True, "edit_posts": True, "edit_published_posts": True},
        encryption_key=KEY, write_enabled=True,
    )
    connection = get_wordpress_connection(
        db, organization_id="org-writer", encryption_key=KEY,
    )
    metadata = get_wordpress_connection_metadata(db, organization_id="org-writer")
    assert connection.write_enabled is True
    assert metadata["write_enabled"] is True


def test_wordpress_schema_migrates_existing_read_only_connection_table():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("""
        CREATE TABLE wordpress_connections (
            organization_id TEXT PRIMARY KEY,
            site_url TEXT NOT NULL,
            username TEXT NOT NULL,
            encrypted_application_password BLOB NOT NULL,
            wp_user_id INTEGER NOT NULL,
            wp_user_name TEXT NOT NULL,
            roles_json TEXT NOT NULL,
            capabilities_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    initialize_wordpress_schema(db)
    columns = {row["name"] for row in db.execute("PRAGMA table_info(wordpress_connections)")}
    assert "write_enabled" in columns



def test_wordpress_staging_host_allowlist_matches_exact_hostname():
    from urllib.parse import urlsplit
    allowed = {"staging.example.com"}
    assert urlsplit("https://staging.example.com").hostname in allowed
    assert urlsplit("https://example.com").hostname not in allowed
    assert urlsplit("https://staging.example.com.attacker.test").hostname not in allowed



def _lock_test_database():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
    db.execute("INSERT INTO organizations (id) VALUES ('org-a')")
    db.execute(
        """CREATE TABLE wordpress_drafts (
            id TEXT PRIMARY KEY, site_url TEXT NOT NULL
        )"""
    )
    db.execute(
        """CREATE TABLE wordpress_draft_executions (
            draft_id TEXT PRIMARY KEY, organization_id TEXT NOT NULL,
            post_id INTEGER NOT NULL, status TEXT NOT NULL
        )"""
    )
    initialize_wordpress_schema(db)
    db.commit()
    return db


def test_wordpress_post_lock_serializes_same_post_and_can_be_released():
    db = _lock_test_database()
    now = "2026-12-07T00:00:00+00:00"
    expiry = "2026-12-07T00:10:00+00:00"
    assert acquire_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=7, lock_token="lock-one", now=now, lease_expires_at=expiry,
    ) == "acquired"
    assert acquire_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=7, lock_token="lock-two", now=now, lease_expires_at=expiry,
    ) == "in_progress"
    assert release_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=7, lock_token="lock-one",
    ) is True
    assert acquire_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=7, lock_token="lock-two", now=now, lease_expires_at=expiry,
    ) == "acquired"


def test_expired_wordpress_lock_is_reclaimed_unless_execution_needs_reconciliation():
    db = _lock_test_database()
    now = "2026-12-07T01:00:00+00:00"
    expired = "2026-12-07T00:00:00+00:00"
    assert acquire_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=9, lock_token="old-lock", now="2026-12-07T00:00:00+00:00",
        lease_expires_at=expired,
    ) == "acquired"
    assert acquire_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=9, lock_token="new-lock", now=now,
        lease_expires_at="2026-12-07T01:10:00+00:00",
    ) == "acquired"

    db.execute(
        "INSERT INTO wordpress_drafts (id, site_url) VALUES ('draft-1', 'https://example.com')"
    )
    db.execute(
        """INSERT INTO wordpress_draft_executions
           (draft_id, organization_id, post_id, status)
           VALUES ('draft-1', 'org-a', 10, 'applying')"""
    )
    db.commit()
    assert acquire_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=10, lock_token="old-lock-10", now="2026-12-07T00:00:00+00:00",
        lease_expires_at=expired,
    ) == "acquired"
    assert acquire_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=10, lock_token="new-lock-10", now=now,
        lease_expires_at="2026-12-07T01:10:00+00:00",
    ) == "needs_reconciliation"
    row = db.execute(
        "SELECT status, lease_expires_at FROM wordpress_post_locks WHERE post_id = 10"
    ).fetchone()
    assert row["status"] == "needs_reconciliation"
    assert row["lease_expires_at"] is None


def test_wordpress_post_lock_needs_reconciliation_blocks_until_manually_resolved():
    db = _lock_test_database()
    now = "2026-12-07T00:00:00+00:00"
    expiry = "2026-12-07T00:10:00+00:00"
    assert acquire_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=12, lock_token="lock-one", now=now, lease_expires_at=expiry,
    ) == "acquired"
    assert mark_wordpress_post_lock_needs_reconciliation(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=12, lock_token="lock-one",
        reason="WordPress update outcome is uncertain.", now=now,
    ) is True
    assert acquire_wordpress_post_lock(
        db, organization_id="org-a", site_url="https://example.com",
        post_id=12, lock_token="lock-two", now=now, lease_expires_at=expiry,
    ) == "needs_reconciliation"

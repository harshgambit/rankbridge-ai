"""Encrypted WordPress connection storage.

WordPress Application Passwords inherit the WordPress user's capabilities.
The API defaults to read-only and can enable narrowly scoped post updates only
when the operator explicitly opts in with a restricted custom role.
"""
from __future__ import annotations

import base64
import os
import sqlite3
from dataclasses import dataclass
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True)
class WordPressConnection:
    organization_id: str
    site_url: str
    username: str
    application_password: str
    wp_user_id: int
    wp_user_name: str
    roles: tuple[str, ...]
    capabilities: dict[str, bool]
    write_enabled: bool
    connected_at: str


def normalize_wordpress_site_url(value: str) -> str:
    site_url = value.strip().rstrip("/")
    parsed = urlsplit(site_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("WordPress site URL must be an absolute HTTPS URL.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("WordPress site URL cannot contain credentials, query or fragment.")
    if parsed.path.endswith("/wp-json") or "/wp-json/" in parsed.path:
        raise ValueError("Enter the WordPress site root, not a REST API URL.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("WordPress site URL contains an invalid port.") from exc
    return site_url


def _key(encoded_key: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(encoded_key.encode("ascii"))
    except Exception as exc:
        raise ValueError("WordPress encryption key must be URL-safe base64.") from exc
    if len(key) != 32:
        raise ValueError("WordPress encryption key must decode to exactly 32 bytes.")
    return key


def _aad(organization_id: str, site_url: str) -> bytes:
    return ("rankbridge:wordpress:" + organization_id + ":" + site_url).encode("utf-8")


def encrypt_application_password(
    password: str, encoded_key: str, organization_id: str, site_url: str,
) -> bytes:
    nonce = os.urandom(12)
    encrypted = AESGCM(_key(encoded_key)).encrypt(
        nonce, password.encode("utf-8"), _aad(organization_id, site_url),
    )
    return nonce + encrypted


def decrypt_application_password(
    ciphertext: bytes, encoded_key: str, organization_id: str, site_url: str,
) -> str:
    if not isinstance(ciphertext, bytes) or len(ciphertext) < 29:
        raise ValueError("Stored WordPress credential is invalid.")
    return AESGCM(_key(encoded_key)).decrypt(
        ciphertext[:12], ciphertext[12:], _aad(organization_id, site_url),
    ).decode("utf-8")


def initialize_wordpress_schema(db: sqlite3.Connection) -> None:
    db.executescript("""
        CREATE TABLE IF NOT EXISTS wordpress_connections (
            organization_id TEXT PRIMARY KEY,
            site_url TEXT NOT NULL,
            username TEXT NOT NULL,
            encrypted_application_password BLOB NOT NULL,
            wp_user_id INTEGER NOT NULL,
            wp_user_name TEXT NOT NULL,
            roles_json TEXT NOT NULL,
            capabilities_json TEXT NOT NULL,
            write_enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
    """)
    columns = {row["name"] for row in db.execute("PRAGMA table_info(wordpress_connections)")}
    if "write_enabled" not in columns:
        db.execute("ALTER TABLE wordpress_connections ADD COLUMN write_enabled INTEGER NOT NULL DEFAULT 0")


def save_wordpress_connection(
    db: sqlite3.Connection, *, organization_id: str, site_url: str,
    username: str, application_password: str, wp_user_id: int,
    wp_user_name: str, roles: list[str], capabilities: dict[str, bool],
    encryption_key: str, write_enabled: bool = False,
) -> None:
    from datetime import datetime, timezone
    encrypted = encrypt_application_password(
        application_password, encryption_key, organization_id, site_url,
    )
    now = datetime.now(timezone.utc).isoformat()
    import json
    with db:
        db.execute(
            """INSERT INTO wordpress_connections
               (organization_id, site_url, username, encrypted_application_password,
                wp_user_id, wp_user_name, roles_json, capabilities_json, write_enabled, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(organization_id) DO UPDATE SET
                 site_url = excluded.site_url,
                 username = excluded.username,
                 encrypted_application_password = excluded.encrypted_application_password,
                 wp_user_id = excluded.wp_user_id,
                 wp_user_name = excluded.wp_user_name,
                 roles_json = excluded.roles_json,
                 capabilities_json = excluded.capabilities_json,
                 write_enabled = excluded.write_enabled,
                 updated_at = excluded.updated_at""",
            (organization_id, site_url, username, encrypted, wp_user_id,
             wp_user_name, json.dumps(roles), json.dumps(capabilities),
             int(write_enabled), now, now),
        )


def get_wordpress_connection(
    db: sqlite3.Connection, *, organization_id: str, encryption_key: str,
) -> WordPressConnection | None:
    import json
    row = db.execute(
        """SELECT * FROM wordpress_connections WHERE organization_id = ?""",
        (organization_id,),
    ).fetchone()
    if row is None:
        return None
    password = decrypt_application_password(
        row["encrypted_application_password"], encryption_key,
        organization_id, row["site_url"],
    )
    return WordPressConnection(
        organization_id=organization_id,
        site_url=row["site_url"],
        username=row["username"],
        application_password=password,
        wp_user_id=row["wp_user_id"],
        wp_user_name=row["wp_user_name"],
        roles=tuple(json.loads(row["roles_json"])),
        capabilities=json.loads(row["capabilities_json"]),
        write_enabled=bool(row["write_enabled"]),
        connected_at=row["created_at"],
    )


def get_wordpress_connection_metadata(
    db: sqlite3.Connection, *, organization_id: str,
) -> dict | None:
    import json
    row = db.execute(
        """SELECT site_url, username, wp_user_id, wp_user_name,
                  roles_json, capabilities_json, write_enabled, created_at, updated_at
           FROM wordpress_connections WHERE organization_id = ?""",
        (organization_id,),
    ).fetchone()
    if row is None:
        return None
    capabilities = json.loads(row["capabilities_json"])
    write_capabilities = (
        "edit_posts", "edit_published_posts", "edit_others_posts", "edit_pages",
        "publish_posts", "delete_posts", "delete_published_posts",
        "delete_private_posts", "delete_others_posts", "manage_options", "upload_files",
    )
    return {
        "site_url": row["site_url"],
        "username": row["username"],
        "wp_user_id": row["wp_user_id"],
        "wp_user_name": row["wp_user_name"],
        "roles": json.loads(row["roles_json"]),
        "capabilities": capabilities,
        "write_capable": any(capabilities.get(name, False) for name in write_capabilities),
        "write_enabled": bool(row["write_enabled"]),
        "connected_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def disconnect_wordpress(db: sqlite3.Connection, *, organization_id: str) -> bool:
    with db:
        cursor = db.execute(
            "DELETE FROM wordpress_connections WHERE organization_id = ?",
            (organization_id,),
        )
    return cursor.rowcount == 1

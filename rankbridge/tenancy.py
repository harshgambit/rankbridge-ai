"""Tenant identity, API-key and organization-scoped authorization primitives.

Identity-provider subjects must be verified by a trusted external login flow
before provisioning. This module does not implement login or browser sessions.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

ALLOWED_ROLES = {"owner", "admin", "member", "viewer"}
ALLOWED_SCOPES = {
    "projects:read", "projects:write", "audits:read", "audits:write",
}


@dataclass(frozen=True)
class AuthenticatedTenantKey:
    organization_id: str
    key_id: str
    scopes: frozenset[str]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def initialize_tenant_schema(db: sqlite3.Connection) -> None:
    """Apply idempotent tenant schema additions to an existing SQLite connection."""
    db.executescript("""
        CREATE TABLE IF NOT EXISTS organizations (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 120),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            identity_provider TEXT NOT NULL,
            external_subject TEXT NOT NULL,
            email TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(identity_provider, external_subject)
        );
        CREATE TABLE IF NOT EXISTS memberships (
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'member', 'viewer')),
            created_at TEXT NOT NULL,
            PRIMARY KEY (organization_id, user_id)
        );
        CREATE TABLE IF NOT EXISTS tenant_api_keys (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 100),
            prefix TEXT NOT NULL UNIQUE,
            secret_hash TEXT NOT NULL,
            scopes_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            last_used_at TEXT,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_tenant_api_keys_org
            ON tenant_api_keys(organization_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS tenant_audit_events (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
            actor_key_id TEXT REFERENCES tenant_api_keys(id) ON DELETE SET NULL,
            action TEXT NOT NULL,
            resource_type TEXT NOT NULL,
            resource_id TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_tenant_events_org_created
            ON tenant_audit_events(organization_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS api_rate_limits (
            subject_type TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            bucket TEXT NOT NULL,
            window_start INTEGER NOT NULL,
            request_count INTEGER NOT NULL CHECK(request_count >= 0),
            updated_at TEXT NOT NULL,
            PRIMARY KEY (subject_type, subject_id, bucket, window_start)
        );
        CREATE INDEX IF NOT EXISTS idx_api_rate_limits_window
            ON api_rate_limits(window_start);
    """)
    columns = {
        row["name"] for row in db.execute("PRAGMA table_info(projects)").fetchall()
    }
    if "organization_id" not in columns:
        db.execute(
            "ALTER TABLE projects ADD COLUMN organization_id TEXT "
            "REFERENCES organizations(id) ON DELETE CASCADE"
        )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_projects_organization "
        "ON projects(organization_id, created_at DESC)"
    )


def create_organization(
    db: sqlite3.Connection,
    *,
    name: str,
    identity_provider: str,
    external_subject: str,
    email: str | None = None,
) -> tuple[str, str]:
    """Create an organization and its initial owner from a trusted IdP subject.

    This function accepts an already-verified identity-provider subject. It does
    not perform login, validate email ownership, or issue browser sessions.
    """
    normalized_name = name.strip()
    if not 1 <= len(normalized_name) <= 120:
        raise ValueError("Organization name must contain 1-120 characters.")
    if not identity_provider.strip() or not external_subject.strip():
        raise ValueError("A verified identity provider and subject are required.")
    user_id, organization_id = str(uuid.uuid4()), str(uuid.uuid4())
    now = _now()
    with db:
        db.execute(
            """INSERT INTO users
               (id, identity_provider, external_subject, email, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            (user_id, identity_provider, external_subject, email, now),
        )
        db.execute(
            "INSERT INTO organizations (id, name, created_at) VALUES (?, ?, ?)",
            (organization_id, normalized_name, now),
        )
        db.execute(
            """INSERT INTO memberships
               (organization_id, user_id, role, created_at)
               VALUES (?, ?, 'owner', ?)""",
            (organization_id, user_id, now),
        )
    return organization_id, user_id


def create_tenant_api_key(
    db: sqlite3.Connection,
    *,
    organization_id: str,
    name: str,
    scopes: Iterable[str],
    expires_at: str | None = None,
) -> tuple[str, str]:
    """Create a tenant API key; return (key_id, raw_key) exactly once."""
    normalized_name = name.strip()
    if not 1 <= len(normalized_name) <= 100:
        raise ValueError("API key name must contain 1-100 characters.")
    normalized_scopes = sorted(set(scopes))
    if not normalized_scopes or set(normalized_scopes) - ALLOWED_SCOPES:
        raise ValueError("API key scopes are empty or contain unsupported permissions.")
    if db.execute("SELECT 1 FROM organizations WHERE id = ?", (organization_id,)).fetchone() is None:
        raise ValueError("Organization not found.")
    key_id = str(uuid.uuid4())
    prefix = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    raw_key = f"rb_live_{prefix}.{secret}"
    with db:
        db.execute(
            """INSERT INTO tenant_api_keys
               (id, organization_id, name, prefix, secret_hash, scopes_json,
                created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (key_id, organization_id, normalized_name, prefix, _digest(secret),
             json.dumps(normalized_scopes), _now(), expires_at),
        )
    return key_id, raw_key


def authenticate_tenant_api_key(
    db: sqlite3.Connection, raw_key: str
) -> AuthenticatedTenantKey | None:
    """Validate a key without storing or logging its plaintext secret."""
    if not isinstance(raw_key, str) or not raw_key.startswith("rb_live_"):
        return None
    try:
        prefix, secret = raw_key.removeprefix("rb_live_").split(".", 1)
    except ValueError:
        return None
    if not prefix or not secret:
        return None
    row = db.execute(
        """SELECT id, organization_id, secret_hash, scopes_json, expires_at, revoked_at
           FROM tenant_api_keys WHERE prefix = ?""",
        (prefix,),
    ).fetchone()
    if row is None or row["revoked_at"] is not None:
        return None
    if not hmac.compare_digest(row["secret_hash"], _digest(secret)):
        return None
    if row["expires_at"]:
        try:
            expiry = datetime.fromisoformat(row["expires_at"])
            if expiry.tzinfo is None:
                return None
            if expiry <= datetime.now(timezone.utc):
                return None
        except ValueError:
            return None
    try:
        scopes = frozenset(json.loads(row["scopes_json"]))
    except (TypeError, json.JSONDecodeError):
        return None
    if not scopes or scopes - ALLOWED_SCOPES:
        return None
    with db:
        updated = db.execute(
            "UPDATE tenant_api_keys SET last_used_at = ? WHERE id = ? AND revoked_at IS NULL",
            (_now(), row["id"]),
        )
    # Revocation may race the initial lookup and secret comparison. Only
    # authenticate if the final conditional write still sees an active key.
    if updated.rowcount != 1:
        return None
    return AuthenticatedTenantKey(
        organization_id=row["organization_id"], key_id=row["id"], scopes=scopes
    )


def revoke_tenant_api_key(db: sqlite3.Connection, *, organization_id: str, key_id: str) -> bool:
    """Revoke only a key owned by the supplied organization."""
    with db:
        cursor = db.execute(
            """UPDATE tenant_api_keys SET revoked_at = ?
               WHERE id = ? AND organization_id = ? AND revoked_at IS NULL""",
            (_now(), key_id, organization_id),
        )
    return cursor.rowcount == 1


def project_belongs_to_organization(
    db: sqlite3.Connection, *, project_id: str, organization_id: str
) -> bool:
    """Tenant-safe existence check; callers must use it before returning a project."""
    return db.execute(
        "SELECT 1 FROM projects WHERE id = ? AND organization_id = ?",
        (project_id, organization_id),
    ).fetchone() is not None

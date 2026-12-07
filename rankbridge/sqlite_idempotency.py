"""SQLite persistence adapter for audit idempotency records.

The API owns request validation and HTTP response mapping; this module owns
SQL statements for the idempotency table. A future PostgreSQL adapter can
implement the same small operations without changing request semantics.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any


def hash_idempotency_key(key: str) -> str | None:
    """Return a one-way digest for a non-empty client key."""
    if not key:
        return None
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def fingerprint_audit_request(project_id: str, payload: dict[str, Any]) -> str:
    """Hash canonical JSON so key reuse is tied to the exact request."""
    canonical = json.dumps(
        {"project_id": project_id, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def find_existing_audit(
    db: sqlite3.Connection, owner_scope: str, key_hash: str
) -> sqlite3.Row | None:
    """Fetch the audit previously associated with an owner-scoped key."""
    return db.execute(
        """SELECT i.request_hash, a.id, a.project_id, a.status, a.created_at,
                  a.finished_at, a.report_json, a.error
           FROM audit_idempotency i
           JOIN audits a ON a.id = i.audit_id
           WHERE i.owner_scope = ? AND i.key_hash = ?""",
        (owner_scope, key_hash),
    ).fetchone()


def store_audit_idempotency(
    db: sqlite3.Connection,
    owner_scope: str,
    key_hash: str,
    request_hash: str,
    audit_id: str,
    created_at: str,
) -> None:
    """Persist the key mapping in the caller's transaction."""
    db.execute(
        """INSERT INTO audit_idempotency
           (owner_scope, key_hash, request_hash, audit_id, created_at)
           VALUES (?, ?, ?, ?, ?)""",
        (owner_scope, key_hash, request_hash, audit_id, created_at),
    )

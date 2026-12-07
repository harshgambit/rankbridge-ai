import hashlib
import json
import sqlite3

from rankbridge.sqlite_idempotency import (
    fingerprint_audit_request,
    find_existing_audit,
    hash_idempotency_key,
    store_audit_idempotency,
)


def test_hash_idempotency_key_never_stores_raw_key():
    key = "client-request-123"
    digest = hash_idempotency_key(key)
    assert digest == hashlib.sha256(key.encode()).hexdigest()
    assert key not in digest
    assert hash_idempotency_key("") is None


def test_fingerprint_is_stable_and_sensitive_to_payload():
    first = fingerprint_audit_request("project-1", {"max_pages": 10, "max_depth": 2})
    reordered = fingerprint_audit_request("project-1", {"max_depth": 2, "max_pages": 10})
    changed = fingerprint_audit_request("project-1", {"max_pages": 20, "max_depth": 2})
    assert first == reordered
    assert first != changed
    assert first != fingerprint_audit_request("project-2", {"max_pages": 10, "max_depth": 2})


def test_sqlite_idempotency_repository_reads_and_writes_in_caller_transaction():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(
        """
        CREATE TABLE audits (
            id TEXT PRIMARY KEY, project_id TEXT NOT NULL, status TEXT NOT NULL,
            created_at TEXT NOT NULL, finished_at TEXT, report_json TEXT, error TEXT
        );
        CREATE TABLE audit_idempotency (
            owner_scope TEXT NOT NULL, key_hash TEXT NOT NULL, request_hash TEXT NOT NULL,
            audit_id TEXT NOT NULL REFERENCES audits(id), created_at TEXT NOT NULL,
            PRIMARY KEY (owner_scope, key_hash)
        );
        INSERT INTO audits (id, project_id, status, created_at)
        VALUES ('audit-1', 'project-1', 'queued', '2026-01-01T00:00:00Z');
        """
    )
    db.execute("BEGIN")
    store_audit_idempotency(
        db, "organization:org-1", "key-hash", "request-hash",
        "audit-1", "2026-01-01T00:00:00Z",
    )
    found = find_existing_audit(db, "organization:org-1", "key-hash")
    assert found["id"] == "audit-1"
    assert found["request_hash"] == "request-hash"
    assert find_existing_audit(db, "organization:org-2", "key-hash") is None
    db.rollback()
    assert find_existing_audit(db, "organization:org-1", "key-hash") is None

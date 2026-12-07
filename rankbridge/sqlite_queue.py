"""SQLite implementation of durable audit queue claiming.

This adapter owns the claim transaction and its SQLite-specific SQL. The
worker module keeps the public compatibility wrapper and orchestration.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

from .audit import AuditOptions
from .storage import connect_sqlite


MAX_ATTEMPTS = 3


def _connect(path: str) -> sqlite3.Connection:
    return connect_sqlite(path, timeout=30.0, busy_timeout_ms=30000)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _lease_until(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def claim_next_job(
    db_path: str, *, worker_id: str, lease_seconds: int = 300,
    max_attempts: int = MAX_ATTEMPTS, max_concurrent_per_tenant: int = 1,
) -> dict | None:
    """Atomically claim the oldest queued job or recover an expired lease."""
    now = _now()
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """UPDATE audit_queue
               SET status = 'failed', worker_id = NULL, lease_expires_at = NULL,
                   updated_at = ?, last_error = 'Cancelled by user.'
               WHERE status = 'running' AND cancel_requested = 1 AND lease_expires_at < ?""",
            (now, now),
        )
        db.execute(
            """UPDATE audits SET status = 'failed', finished_at = ?, error = 'Cancelled by user.'
               WHERE id IN (
                 SELECT audit_id FROM audit_queue
                 WHERE status = 'failed' AND cancel_requested = 1
               ) AND status = 'running'""",
            (now,),
        )
        db.execute(
            """UPDATE audit_queue
               SET status = 'failed', worker_id = NULL, lease_expires_at = NULL,
                   updated_at = ?, last_error = 'Worker lease expired after maximum attempts.'
               WHERE status = 'running' AND lease_expires_at < ? AND attempt_count >= ?""",
            (now, now, max_attempts),
        )
        db.execute(
            """UPDATE audits SET status = 'failed', finished_at = ?,
               error = 'Audit worker stopped before completing this job.'
               WHERE id IN (
                 SELECT audit_id FROM audit_queue WHERE status = 'failed'
               ) AND status IN ('queued', 'running')""",
            (now,),
        )
        row = db.execute(
            """SELECT q.audit_id, q.max_pages, q.max_depth, q.timeout,
                      q.attempt_count, q.status AS queue_status,
                      a.project_id, p.base_url, p.organization_id
               FROM audit_queue q
               JOIN audits a ON a.id = q.audit_id
               JOIN projects p ON p.id = a.project_id
               WHERE q.attempt_count < ? AND q.cancel_requested = 0
                 AND (q.status = 'queued'
                      OR (q.status = 'running' AND q.lease_expires_at < ?))
                 AND (
                   SELECT COUNT(*)
                   FROM audit_queue active_q
                   JOIN audits active_a ON active_a.id = active_q.audit_id
                   JOIN projects active_p ON active_p.id = active_a.project_id
                   WHERE COALESCE(active_p.organization_id, '__local__')
                         = COALESCE(p.organization_id, '__local__')
                     AND active_q.status = 'running'
                     AND active_q.lease_expires_at > ?
                 ) < ?
               ORDER BY q.created_at ASC, q.audit_id ASC
               LIMIT 1""",
            (max_attempts, now, now, max_concurrent_per_tenant),
        ).fetchone()
        if row is None:
            db.commit()
            return None
        attempt = row["attempt_count"] + 1
        db.execute(
            """UPDATE audit_queue
               SET status = 'running', attempt_count = ?, worker_id = ?,
                   lease_expires_at = ?, updated_at = ?
               WHERE audit_id = ?""",
            (attempt, worker_id, _lease_until(lease_seconds), now, row["audit_id"]),
        )
        db.execute(
            "UPDATE audits SET status = 'running', finished_at = NULL, error = NULL WHERE id = ?",
            (row["audit_id"],),
        )
        if row["queue_status"] == "running":
            # An expired lease means a worker restarted or died. Keep the last
            # durable counters rather than pretending the crawl began from zero.
            db.execute(
                """UPDATE audit_progress SET stage = 'resuming', updated_at = ?
                   WHERE audit_id = ?""",
                (now, row["audit_id"]),
            )
        else:
            db.execute(
                """INSERT INTO audit_progress
                   (audit_id, stage, pages_crawled, pages_skipped, pages_discovered, updated_at)
                   VALUES (?, 'starting', 0, 0, NULL, ?)
                   ON CONFLICT(audit_id) DO UPDATE SET
                     stage = 'starting', pages_crawled = 0, pages_skipped = 0,
                     pages_discovered = NULL, updated_at = excluded.updated_at""",
                (row["audit_id"], now),
            )
        db.execute(
            """INSERT INTO audit_progress_events
               (audit_id, stage, pages_crawled, pages_skipped, pages_discovered, created_at)
               SELECT audit_id, stage, pages_crawled, pages_skipped, pages_discovered, ?
               FROM audit_progress WHERE audit_id = ?""",
            (now, row["audit_id"]),
        )
        db.commit()
        return {
            "audit_id": row["audit_id"],
            "project_id": row["project_id"],
            "target": row["base_url"],
            "organization_id": row["organization_id"],
            "options": AuditOptions(
                max_pages=row["max_pages"],
                max_depth=row["max_depth"],
                timeout=row["timeout"],
            ),
            "attempt_count": attempt,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()



def renew_lease(db_path: str, audit_id: str, worker_id: str, lease_seconds: int) -> bool:
    """Renew only a live lease; an expired lease is permanently fenced."""
    now = _now()
    db = _connect(db_path)
    try:
        cursor = db.execute(
            """UPDATE audit_queue SET lease_expires_at = ?, updated_at = ?
               WHERE audit_id = ? AND worker_id = ? AND status = 'running'
                 AND lease_expires_at > ?""",
            (_lease_until(lease_seconds), now, audit_id, worker_id, now),
        )
        db.commit()
        return cursor.rowcount == 1
    finally:
        db.close()

"""PostgreSQL primitives for safely claiming audit jobs across workers.

This module is intentionally not wired into the API/worker yet. It defines and
tests the queue contract needed before switching the application backend.
The claim transaction serializes the short tenant-capacity check, then uses
SKIP LOCKED and a monotonically increasing fencing token for ownership.
"""
from __future__ import annotations

from typing import Any


def initialize_postgres_queue_schema(connection: Any) -> None:
    """Create the PostgreSQL queue table and indexes.

    The projects and audits tables must already exist in the target schema.
    """
    with connection.transaction():
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_queue (
                audit_id TEXT PRIMARY KEY REFERENCES audits(id) ON DELETE CASCADE,
                max_pages INTEGER NOT NULL CHECK (max_pages > 0),
                max_depth INTEGER NOT NULL CHECK (max_depth >= 0),
                timeout DOUBLE PRECISION NOT NULL CHECK (timeout > 0),
                status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
                attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
                worker_id TEXT,
                lease_expires_at TIMESTAMPTZ,
                fencing_token BIGINT NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                last_error TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_audit_queue_status_created
            ON audit_queue(status, created_at, audit_id)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_audit_queue_live_tenant_lease
            ON audit_queue(status, lease_expires_at)
            WHERE status = 'running'
            """
        )


def claim_next_job(
    connection: Any,
    *,
    worker_id: str,
    lease_seconds: int = 300,
    max_attempts: int = 3,
    max_concurrent_per_tenant: int = 1,
) -> dict | None:
    """Claim one job atomically and return its new fencing token.

    A transaction-scoped advisory lock serializes the brief capacity check so
    two workers cannot both exceed a tenant's configured concurrency limit.
    SKIP LOCKED remains in place for correctness if claim policy is later
    partitioned into independent tenant locks.
    """
    if not worker_id or not worker_id.strip():
        raise ValueError("worker_id is required.")
    if not 1 <= lease_seconds <= 86400:
        raise ValueError("lease_seconds must be between 1 and 86400.")
    if max_attempts < 1:
        raise ValueError("max_attempts must be positive.")
    if max_concurrent_per_tenant < 1:
        raise ValueError("max_concurrent_per_tenant must be positive.")

    with connection.transaction():
        # This deliberately serializes only claim operations, not job execution.
        connection.execute(
            "SELECT pg_advisory_xact_lock(hashtext('rankbridge-audit-claim'))"
        )
        # Terminalize cancelled jobs and expired leases that exhausted retries.
        connection.execute(
            """
            UPDATE audit_queue
            SET status = 'failed',
                worker_id = NULL,
                lease_expires_at = NULL,
                updated_at = now(),
                last_error = CASE
                    WHEN cancel_requested THEN 'Cancelled by user.'
                    ELSE 'Worker lease expired after maximum attempts.'
                END
            WHERE status IN ('queued', 'running')
              AND (
                  cancel_requested = TRUE
                  OR (
                      status = 'running'
                      AND lease_expires_at < now()
                      AND attempt_count >= %s
                  )
              )
            """,
            (max_attempts,),
        )
        connection.execute(
            """
            UPDATE audits AS a
            SET status = 'failed',
                finished_at = now(),
                error = q.last_error
            FROM audit_queue AS q
            WHERE q.audit_id = a.id
              AND q.status = 'failed'
              AND a.status IN ('queued', 'running')
            """
        )
        row = connection.execute(
            """
            SELECT q.audit_id, q.max_pages, q.max_depth, q.timeout,
                   q.attempt_count, q.status AS queue_status,
                   a.project_id, p.base_url, p.organization_id
            FROM audit_queue q
            JOIN audits a ON a.id = q.audit_id
            JOIN projects p ON p.id = a.project_id
            WHERE q.attempt_count < %s
              AND q.cancel_requested = FALSE
              AND (
                  q.status = 'queued'
                  OR (q.status = 'running' AND q.lease_expires_at < now())
              )
              AND (
                  SELECT count(*)
                  FROM audit_queue active_q
                  JOIN audits active_a ON active_a.id = active_q.audit_id
                  JOIN projects active_p ON active_p.id = active_a.project_id
                  WHERE COALESCE(active_p.organization_id, '__local__')
                        = COALESCE(p.organization_id, '__local__')
                    AND active_q.status = 'running'
                    AND active_q.lease_expires_at > now()
              ) < %s
            ORDER BY q.created_at ASC, q.audit_id ASC
            LIMIT 1
            FOR UPDATE OF q SKIP LOCKED
            """,
            (max_attempts, max_concurrent_per_tenant),
        ).fetchone()
        if row is None:
            return None

        claimed = connection.execute(
            """
            UPDATE audit_queue
            SET status = 'running',
                attempt_count = attempt_count + 1,
                worker_id = %s,
                lease_expires_at = now() + (%s * interval '1 second'),
                fencing_token = fencing_token + 1,
                updated_at = now(),
                last_error = NULL
            WHERE audit_id = %s
            RETURNING attempt_count, fencing_token, lease_expires_at
            """,
            (worker_id.strip(), lease_seconds, row["audit_id"]),
        ).fetchone()
        connection.execute(
            "UPDATE audits SET status = 'running', finished_at = NULL, error = NULL WHERE id = %s",
            (row["audit_id"],),
        )
        return {
            "audit_id": row["audit_id"],
            "project_id": row["project_id"],
            "target": row["base_url"],
            "organization_id": row["organization_id"],
            "max_pages": row["max_pages"],
            "max_depth": row["max_depth"],
            "timeout": row["timeout"],
            "attempt_count": claimed["attempt_count"],
            "fencing_token": claimed["fencing_token"],
            "lease_expires_at": claimed["lease_expires_at"],
        }


def renew_lease(
    connection: Any,
    *,
    audit_id: str,
    worker_id: str,
    fencing_token: int,
    lease_seconds: int = 300,
) -> bool:
    """Renew a live lease only if worker and fencing token still match."""
    if not 1 <= lease_seconds <= 86400:
        raise ValueError("lease_seconds must be between 1 and 86400.")
    cursor = connection.execute(
        """
        UPDATE audit_queue
        SET lease_expires_at = now() + (%s * interval '1 second'),
            updated_at = now()
        WHERE audit_id = %s
          AND worker_id = %s
          AND fencing_token = %s
          AND status = 'running'
          AND lease_expires_at > now()
        """,
        (lease_seconds, audit_id, worker_id, fencing_token),
    )
    return cursor.rowcount == 1


def finish_job(
    connection: Any,
    *,
    audit_id: str,
    worker_id: str,
    fencing_token: int,
    success: bool,
    error: str | None = None,
) -> bool:
    """Finalize a job only while this worker still owns its live lease."""
    with connection.transaction():
        owner = connection.execute(
            """
            SELECT cancel_requested FROM audit_queue
            WHERE audit_id = %s AND worker_id = %s
              AND fencing_token = %s AND status = 'running'
              AND lease_expires_at > now()
            FOR UPDATE
            """,
            (audit_id, worker_id, fencing_token),
        ).fetchone()
        if owner is None:
            return False
        cancelled = bool(owner["cancel_requested"])
        state = "failed" if cancelled or not success else "completed"
        final_error = "Cancelled by user." if cancelled else error
        connection.execute(
            """
            UPDATE audit_queue
            SET status = %s, worker_id = NULL, lease_expires_at = NULL,
                updated_at = now(), last_error = %s
            WHERE audit_id = %s AND worker_id = %s AND fencing_token = %s
            """,
            (state, final_error, audit_id, worker_id, fencing_token),
        )
        connection.execute(
            """
            UPDATE audits
            SET status = %s, finished_at = now(), error = %s
            WHERE id = %s
            """,
            (state, final_error, audit_id),
        )
        return True

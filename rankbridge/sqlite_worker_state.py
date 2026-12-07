"""SQLite repository for audit worker cancellation and finalization state."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from .storage import connect_sqlite


MAX_ATTEMPTS = 3
CANCELLED_MESSAGE = "Cancelled by user."


def _connect(path: str) -> sqlite3.Connection:
    return connect_sqlite(path, timeout=30.0, busy_timeout_ms=30000)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _set_progress_stage(
    db: sqlite3.Connection, audit_id: str, stage: str, now: str,
) -> None:
    db.execute(
        "UPDATE audit_progress SET stage = ?, updated_at = ? WHERE audit_id = ?",
        (stage, now, audit_id),
    )
    db.execute(
        """INSERT INTO audit_progress_events
           (audit_id, stage, pages_crawled, pages_skipped, pages_discovered, created_at)
           SELECT audit_id, stage, pages_crawled, pages_skipped, pages_discovered, ?
           FROM audit_progress WHERE audit_id = ?""",
        (now, audit_id),
    )


def is_cancel_requested(db_path: str, audit_id: str, worker_id: str) -> bool:
    db = _connect(db_path)
    try:
        row = db.execute(
            """SELECT cancel_requested FROM audit_queue WHERE audit_id = ? AND worker_id = ?
               AND status = 'running' AND lease_expires_at > ?""",
            (audit_id, worker_id, _now()),
        ).fetchone()
        return bool(row and row["cancel_requested"])
    finally:
        db.close()


def finish_cancelled(db_path: str, audit_id: str, worker_id: str) -> None:
    now = _now()
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        owner = db.execute(
            """SELECT 1 FROM audit_queue WHERE audit_id = ? AND worker_id = ?
               AND status = 'running' AND lease_expires_at > ?""",
            (audit_id, worker_id, now),
        ).fetchone()
        if owner is None:
            db.commit()
            return
        db.execute(
            """UPDATE audit_queue SET status = 'failed', worker_id = NULL,
               lease_expires_at = NULL, updated_at = ?, last_error = ?
               WHERE audit_id = ? AND worker_id = ?""",
            (now, CANCELLED_MESSAGE, audit_id, worker_id),
        )
        db.execute(
            "UPDATE audits SET status = 'failed', finished_at = ?, error = ? WHERE id = ?",
            (now, CANCELLED_MESSAGE, audit_id),
        )
        _set_progress_stage(db, audit_id, "cancelled", now)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def finish_success(
    db_path: str, audit_id: str, worker_id: str, report_json: str,
) -> None:
    now = _now()
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        owner = db.execute(
            """SELECT cancel_requested FROM audit_queue WHERE audit_id = ? AND worker_id = ?
               AND status = 'running' AND lease_expires_at > ?""",
            (audit_id, worker_id, now),
        ).fetchone()
        if owner is None:
            db.commit()
            return
        if owner["cancel_requested"]:
            db.execute(
                """UPDATE audit_queue SET status = 'failed', worker_id = NULL,
                   lease_expires_at = NULL, updated_at = ?, last_error = ?
                   WHERE audit_id = ? AND worker_id = ?""",
                (now, CANCELLED_MESSAGE, audit_id, worker_id),
            )
            db.execute(
                "UPDATE audits SET status = 'failed', finished_at = ?, error = ? WHERE id = ?",
                (now, CANCELLED_MESSAGE, audit_id),
            )
            _set_progress_stage(db, audit_id, "cancelled", now)
            db.commit()
            return
        db.execute(
            """UPDATE audits SET status = 'completed', finished_at = ?,
               report_json = ?, error = NULL WHERE id = ?""",
            (now, report_json, audit_id),
        )
        _set_progress_stage(db, audit_id, "completed", now)
        db.execute(
            """UPDATE audit_queue SET status = 'completed', worker_id = NULL,
               lease_expires_at = NULL, updated_at = ?, last_error = NULL
               WHERE audit_id = ? AND worker_id = ?""",
            (now, audit_id, worker_id),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def finish_failure(
    db_path: str, audit_id: str, worker_id: str, attempt_count: int,
    max_attempts: int = MAX_ATTEMPTS,
) -> None:
    now = _now()
    retry = attempt_count < max_attempts
    queue_status = "queued" if retry else "failed"
    audit_status = "queued" if retry else "failed"
    message = (
        "Audit attempt failed; retry scheduled."
        if retry else "Audit failed after maximum attempts."
    )
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        owner = db.execute(
            """SELECT cancel_requested FROM audit_queue WHERE audit_id = ? AND worker_id = ?
               AND status = 'running' AND lease_expires_at > ?""",
            (audit_id, worker_id, now),
        ).fetchone()
        if owner is None:
            db.commit()
            return
        if owner["cancel_requested"]:
            db.execute(
                """UPDATE audit_queue SET status = 'failed', worker_id = NULL,
                   lease_expires_at = NULL, updated_at = ?, last_error = ?
                   WHERE audit_id = ? AND worker_id = ?""",
                (now, CANCELLED_MESSAGE, audit_id, worker_id),
            )
            db.execute(
                "UPDATE audits SET status = 'failed', finished_at = ?, error = ? WHERE id = ?",
                (now, CANCELLED_MESSAGE, audit_id),
            )
            db.commit()
            return
        db.execute(
            """UPDATE audit_queue SET status = ?, worker_id = NULL,
               lease_expires_at = NULL, updated_at = ?, last_error = ?
               WHERE audit_id = ? AND worker_id = ?""",
            (queue_status, now, message, audit_id, worker_id),
        )
        db.execute(
            """UPDATE audits SET status = ?, finished_at = ?, error = ?
               WHERE id = ?""",
            (audit_status, None if retry else now, message, audit_id),
        )
        _set_progress_stage(db, audit_id, "retrying" if retry else "failed", now)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

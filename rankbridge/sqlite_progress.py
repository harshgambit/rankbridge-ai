"""SQLite repository for durable audit progress snapshots and events."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from .storage import connect_sqlite


def _connect(path: str) -> sqlite3.Connection:
    return connect_sqlite(path, timeout=30.0, busy_timeout_ms=30000)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def persist_progress(
    db_path: str, audit_id: str, worker_id: str, snapshot: dict,
) -> None:
    """Atomically persist progress only while the caller owns a live lease.

    The event is appended in the same transaction as the snapshot update, so
    failed event writes cannot leave the durable snapshot ahead of its history.
    """
    now = _now()
    stage = snapshot.get("stage", "crawling")
    crawled = max(0, int(snapshot.get("pages_crawled", 0)))
    skipped = max(0, int(snapshot.get("pages_skipped", 0)))
    discovered = snapshot.get("pages_discovered")
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        updated = db.execute(
            """UPDATE audit_progress
               SET stage = ?, pages_crawled = ?, pages_skipped = ?,
                   pages_discovered = ?, updated_at = ?
               WHERE audit_id = ? AND EXISTS (
                 SELECT 1 FROM audit_queue
                 WHERE audit_id = ? AND worker_id = ? AND status = 'running'
                   AND lease_expires_at > ?
               )""",
            (stage, crawled, skipped, discovered, now, audit_id, audit_id, worker_id, now),
        )
        if updated.rowcount:
            db.execute(
                """INSERT INTO audit_progress_events
                   (audit_id, stage, pages_crawled, pages_skipped, pages_discovered, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (audit_id, stage, crawled, skipped, discovered, now),
            )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

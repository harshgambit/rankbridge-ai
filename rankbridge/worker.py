"""Durable SQLite-backed audit worker.

The API may opportunistically process one queued job after accepting a request.
A dedicated worker process provides restart recovery and retries for self-hosted
deployments. SQLite transactions ensure a job is claimed by only one worker.
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable

from .audit import AuditOptions, audit_site


MAX_ATTEMPTS = 3


def _connect(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path, timeout=30.0)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA busy_timeout = 30000")
    return db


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


def _renew_lease(db_path: str, audit_id: str, worker_id: str, lease_seconds: int) -> bool:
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


def _heartbeat(
    db_path: str, audit_id: str, worker_id: str, lease_seconds: int,
    stop: threading.Event, lease_lost: threading.Event | None = None,
) -> None:
    interval = max(1.0, lease_seconds / 3)
    while not stop.wait(interval):
        if not _renew_lease(db_path, audit_id, worker_id, lease_seconds):
            if lease_lost is not None:
                lease_lost.set()
            return


def _persist_progress(db_path: str, audit_id: str, worker_id: str, snapshot: dict) -> None:
    """Persist a snapshot and append an event only while this worker owns the lease."""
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


def _is_cancel_requested(db_path: str, audit_id: str, worker_id: str) -> bool:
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


def _set_progress_stage(db: sqlite3.Connection, audit_id: str, stage: str, now: str) -> None:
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


def _finish_cancelled(db_path: str, audit_id: str, worker_id: str) -> None:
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
               lease_expires_at = NULL, updated_at = ?, last_error = 'Cancelled by user.'
               WHERE audit_id = ? AND worker_id = ?""",
            (now, audit_id, worker_id),
        )
        db.execute(
            "UPDATE audits SET status = 'failed', finished_at = ?, error = 'Cancelled by user.' WHERE id = ?",
            (now, audit_id),
        )
        _set_progress_stage(db, audit_id, "cancelled", now)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _finish_success(db_path: str, audit_id: str, worker_id: str, report_json: str) -> None:
    now = _now()
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        owner = db.execute(
            """SELECT cancel_requested FROM audit_queue WHERE audit_id = ? AND worker_id = ?
               AND status = 'running' AND lease_expires_at > ?""",
            (audit_id, worker_id, _now()),
        ).fetchone()
        if owner is None:
            db.commit()
            return
        if owner["cancel_requested"]:
            db.execute(
                """UPDATE audit_queue SET status = 'failed', worker_id = NULL,
                   lease_expires_at = NULL, updated_at = ?, last_error = 'Cancelled by user.'
                   WHERE audit_id = ? AND worker_id = ?""",
                (now, audit_id, worker_id),
            )
            db.execute(
                "UPDATE audits SET status = 'failed', finished_at = ?, error = 'Cancelled by user.' WHERE id = ?",
                (now, audit_id),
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


def _finish_failure(
    db_path: str, audit_id: str, worker_id: str, attempt_count: int,
    max_attempts: int = MAX_ATTEMPTS,
) -> None:
    now = _now()
    retry = attempt_count < max_attempts
    queue_status = "queued" if retry else "failed"
    audit_status = "queued" if retry else "failed"
    message = "Audit attempt failed; retry scheduled." if retry else "Audit failed after maximum attempts."
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        owner = db.execute(
            """SELECT cancel_requested FROM audit_queue WHERE audit_id = ? AND worker_id = ?
               AND status = 'running' AND lease_expires_at > ?""",
            (audit_id, worker_id, _now()),
        ).fetchone()
        if owner is None:
            db.commit()
            return
        if owner["cancel_requested"]:
            db.execute(
                """UPDATE audit_queue SET status = 'failed', worker_id = NULL,
                   lease_expires_at = NULL, updated_at = ?, last_error = 'Cancelled by user.'
                   WHERE audit_id = ? AND worker_id = ?""",
                (now, audit_id, worker_id),
            )
            db.execute(
                "UPDATE audits SET status = 'failed', finished_at = ?, error = 'Cancelled by user.' WHERE id = ?",
                (now, audit_id),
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


def process_next_job(
    db_path: str, *, audit_function: Callable = audit_site,
    worker_id: str | None = None, lease_seconds: int | None = None,
    max_attempts: int = MAX_ATTEMPTS,
    max_concurrent_per_tenant: int | None = None,
) -> bool:
    """Process one job. Returns False when the queue is empty."""
    worker = worker_id or "inline-" + uuid.uuid4().hex
    lease = lease_seconds or int(os.getenv("RANKBRIDGE_WORKER_LEASE_SECONDS", "300"))
    concurrency = max_concurrent_per_tenant or int(
        os.getenv("RANKBRIDGE_TENANT_MAX_CONCURRENT_AUDITS", "1")
    )
    job = claim_next_job(
        db_path, worker_id=worker, lease_seconds=lease, max_attempts=max_attempts,
        max_concurrent_per_tenant=concurrency,
    )
    if job is None:
        return False
    stop = threading.Event()
    lease_lost = threading.Event()
    heartbeat = threading.Thread(
        target=_heartbeat,
        args=(db_path, job["audit_id"], worker, lease, stop, lease_lost),
        daemon=True,
    )
    heartbeat.start()
    try:
        if audit_function is audit_site:
            def persist_snapshot(snapshot: dict) -> None:
                if lease_lost.is_set():
                    raise RuntimeError("Worker lease lost.")
                _persist_progress(db_path, job["audit_id"], worker, snapshot)
                if lease_lost.is_set():
                    raise RuntimeError("Worker lease lost.")

            report = audit_function(
                job["target"], job["options"],
                progress_callback=persist_snapshot,
            )
        else:
            report = audit_function(job["target"], job["options"])
        if _is_cancel_requested(db_path, job["audit_id"], worker):
            _finish_cancelled(db_path, job["audit_id"], worker)
        else:
            _finish_success(db_path, job["audit_id"], worker, report.model_dump_json())
    except Exception:
        _finish_failure(
            db_path, job["audit_id"], worker, job["attempt_count"],
            max_attempts=max_attempts,
        )
    finally:
        stop.set()
        heartbeat.join(timeout=2)
    return True


def prune_retained_data(
    db_path: str, *, audit_retention_days: int | None = None,
    activity_retention_days: int | None = None, batch_size: int | None = None,
    now: datetime | None = None,
) -> dict[str, int]:
    """Prune opted-in historical data in bounded batches.

    Retention is disabled by default (0 days). Only terminal audits are eligible;
    audits with WordPress drafts are retained because they anchor CMS review and
    before/after execution history. Queued/running jobs and project records are
    never removed by this policy.
    """
    audit_days = (
        int(os.getenv("RANKBRIDGE_AUDIT_RETENTION_DAYS", "0"))
        if audit_retention_days is None else int(audit_retention_days)
    )
    activity_days = (
        int(os.getenv("RANKBRIDGE_ACTIVITY_RETENTION_DAYS", "0"))
        if activity_retention_days is None else int(activity_retention_days)
    )
    limit = (
        int(os.getenv("RANKBRIDGE_RETENTION_BATCH_SIZE", "500"))
        if batch_size is None else int(batch_size)
    )
    limit = max(1, min(limit, 5000))
    current = now or datetime.now(timezone.utc)
    deleted = {"audits_deleted": 0, "activity_events_deleted": 0}
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        if audit_days > 0:
            cutoff = (current - timedelta(days=audit_days)).isoformat()
            cursor = db.execute(
                """DELETE FROM audits
                   WHERE id IN (
                     SELECT a.id FROM audits a
                     WHERE a.status IN ('completed', 'failed')
                       AND a.finished_at IS NOT NULL
                       AND a.finished_at < ?
                       AND NOT EXISTS (
                         SELECT 1 FROM wordpress_drafts d WHERE d.audit_id = a.id
                       )
                     ORDER BY a.finished_at ASC
                     LIMIT ?
                   )""",
                (cutoff, limit),
            )
            deleted["audits_deleted"] = max(0, cursor.rowcount)
        if activity_days > 0:
            cutoff = (current - timedelta(days=activity_days)).isoformat()
            cursor = db.execute(
                """DELETE FROM tenant_audit_events
                   WHERE id IN (
                     SELECT id FROM tenant_audit_events
                     WHERE created_at < ?
                     ORDER BY created_at ASC
                     LIMIT ?
                   )""",
                (cutoff, limit),
            )
            deleted["activity_events_deleted"] = max(0, cursor.rowcount)
        db.commit()
        return deleted
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def run_worker() -> None:
    """Run the persistent worker loop until the process is stopped."""
    from .egress import validate_application_egress_configuration
    validate_application_egress_configuration()
    db_path = os.getenv("RANKBRIDGE_DATABASE_PATH", "rankbridge.sqlite3")
    worker_id = "worker-" + uuid.uuid4().hex
    poll_seconds = max(0.2, float(os.getenv("RANKBRIDGE_WORKER_POLL_SECONDS", "2")))
    lease_seconds = max(30, int(os.getenv("RANKBRIDGE_WORKER_LEASE_SECONDS", "300")))
    max_concurrent = max(1, int(os.getenv("RANKBRIDGE_TENANT_MAX_CONCURRENT_AUDITS", "1")))
    print("RankBridge audit worker started.")
    last_retention_run = 0.0
    last_gsc_schedule_run = 0.0
    last_bing_schedule_run = 0.0
    while True:
        try:
            now_monotonic = time.monotonic()
            if now_monotonic - last_retention_run >= 24 * 60 * 60:
                pruned = prune_retained_data(db_path)
                if any(pruned.values()):
                    print(
                        "RankBridge retention pruned "
                        f"{pruned['audits_deleted']} audits and "
                        f"{pruned['activity_events_deleted']} activity events."
                    )
                last_retention_run = now_monotonic
            if now_monotonic - last_gsc_schedule_run >= 60:
                from .gsc_scheduler import process_due_gsc_schedules
                processed_schedules = process_due_gsc_schedules(db_path, worker_id=worker_id)
                if processed_schedules:
                    print(f"RankBridge processed {processed_schedules} scheduled Search Console sync(s).")
                last_gsc_schedule_run = now_monotonic
            if now_monotonic - last_bing_schedule_run >= 60:
                from .bing_scheduler import process_due_bing_schedules
                processed_bing = process_due_bing_schedules(db_path, worker_id=worker_id)
                if processed_bing:
                    print(f"RankBridge processed {processed_bing} scheduled Bing sync(s).")
                last_bing_schedule_run = now_monotonic
            worked = process_next_job(
                db_path, worker_id=worker_id, lease_seconds=lease_seconds,
                max_concurrent_per_tenant=max_concurrent,
            )
            if not worked:
                time.sleep(poll_seconds)
        except KeyboardInterrupt:
            print("RankBridge audit worker stopping.")
            return
        except Exception:
            print("RankBridge worker loop encountered an error; retrying.")
            time.sleep(poll_seconds)

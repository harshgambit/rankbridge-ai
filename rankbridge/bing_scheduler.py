"""Durable worker for opted-in Bing Webmaster traffic refresh schedules."""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from .bing_webmaster import (
    build_bing_traffic_report,
    get_bing_rank_traffic_stats,
    get_bing_refresh_token,
    get_bing_user_sites,
    refresh_bing_access_token,
)


def _connect(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path, timeout=30.0)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA busy_timeout = 30000")
    return db


def _stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _scheduled_report(db: sqlite3.Connection, schedule: sqlite3.Row, now: datetime) -> dict:
    encryption_key = os.getenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", "")
    client_id = os.getenv("RANKBRIDGE_BING_CLIENT_ID", "")
    client_secret = os.getenv("RANKBRIDGE_BING_CLIENT_SECRET", "")
    if not all((encryption_key, client_id, client_secret)):
        raise RuntimeError("Bing Webmaster integration is not configured.")
    refresh_token = get_bing_refresh_token(
        db, organization_id=schedule["organization_id"],
        encryption_key=encryption_key,
    )
    if refresh_token is None:
        raise LookupError("Bing Webmaster is disconnected.")
    access_token = refresh_bing_access_token(
        refresh_token=refresh_token, client_id=client_id,
        client_secret=client_secret,
    )
    sites = get_bing_user_sites(access_token)
    if not any(site["site_url"] == schedule["site_url"] for site in sites):
        raise PermissionError("The connected Bing account no longer has access to this site.")
    end_date = now.date() - timedelta(days=3)
    start_date = end_date - timedelta(days=schedule["lookback_days"] - 1)
    stats = get_bing_rank_traffic_stats(access_token, schedule["site_url"])
    return build_bing_traffic_report(
        site_url=schedule["site_url"],
        start_date=start_date.isoformat(),
        end_date=end_date.isoformat(),
        stats=stats,
    )


def process_due_bing_schedules(
    db_path: str, *, worker_id: str | None = None,
    now: datetime | None = None, limit: int = 1,
) -> int:
    """Claim and execute due Bing schedules, returning the number attempted."""
    if not all(os.getenv(name) for name in (
        "RANKBRIDGE_TOKEN_ENCRYPTION_KEY",
        "RANKBRIDGE_BING_CLIENT_ID",
        "RANKBRIDGE_BING_CLIENT_SECRET",
    )):
        return 0
    current = now or datetime.now(timezone.utc)
    stamp = _stamp(current)
    worker = worker_id or "bing-" + uuid.uuid4().hex
    attempted = 0
    for _ in range(max(1, min(limit, 10))):
        db = _connect(db_path)
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT * FROM bing_sync_schedules
                   WHERE enabled = 1 AND next_run_at <= ?
                     AND (lease_expires_at IS NULL OR lease_expires_at < ?)
                   ORDER BY next_run_at ASC, created_at ASC LIMIT 1""",
                (stamp, stamp),
            ).fetchone()
            if row is None:
                db.commit()
                break
            lease = _stamp(current + timedelta(minutes=10))
            updated = db.execute(
                """UPDATE bing_sync_schedules
                   SET worker_id = ?, lease_expires_at = ?, updated_at = ?
                   WHERE id = ? AND enabled = 1
                     AND (lease_expires_at IS NULL OR lease_expires_at < ?)""",
                (worker, lease, stamp, row["id"], stamp),
            )
            if updated.rowcount != 1:
                db.commit()
                continue
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

        attempted += 1
        success_at = _stamp(current)
        try:
            with _connect(db_path) as db:
                report = _scheduled_report(db, row, current)
            sync_id = str(uuid.uuid4())
            next_run = _stamp(current + timedelta(hours=row["frequency_hours"]))
            with _connect(db_path) as db:
                db.execute("BEGIN IMMEDIATE")
                still_owned = db.execute(
                    """SELECT 1 FROM bing_sync_schedules
                       WHERE id = ? AND worker_id = ? AND enabled = 1""",
                    (row["id"], worker),
                ).fetchone()
                if still_owned is None:
                    # A paused schedule keeps its lease while the network call is in flight.
                    # Release that lease when the call returns; deleted or reconfigured rows
                    # are left untouched because their worker_id no longer matches.
                    db.execute(
                        """UPDATE bing_sync_schedules
                           SET worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                           WHERE id = ? AND worker_id = ? AND enabled = 0""",
                        (success_at, row["id"], worker),
                    )
                    db.commit()
                    continue
                db.execute(
                    """INSERT INTO bing_syncs
                       (id, organization_id, site_url, start_date, end_date, report_json, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        sync_id, row["organization_id"], row["site_url"],
                        report["start_date"], report["end_date"],
                        json.dumps(report, separators=(",", ":")), success_at,
                    ),
                )
                db.execute(
                    """UPDATE bing_sync_schedules
                       SET last_run_at = ?, next_run_at = ?, last_error = NULL,
                           worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                       WHERE id = ? AND worker_id = ?""",
                    (success_at, next_run, success_at, row["id"], worker),
                )
                db.execute(
                    """INSERT INTO tenant_audit_events
                       (id, organization_id, actor_user_id, actor_key_id, action,
                        resource_type, resource_id, metadata_json, created_at)
                       VALUES (?, ?, ?, NULL, 'integration.bing_webmaster.scheduled_synced',
                               'bing_sync', ?, ?, ?)""",
                    (
                        str(uuid.uuid4()), row["organization_id"], row["created_by_user_id"],
                        sync_id, json.dumps({
                            "schedule_id": row["id"], "site_url": row["site_url"],
                            "rows_returned": report["rows_returned"],
                        }, separators=(",", ":")), success_at,
                    ),
                )
                db.commit()
        except Exception as exc:
            error = (
                "Bing Webmaster disconnected; reconnect the integration."
                if isinstance(exc, LookupError)
                else "Scheduled Bing sync failed; check site access and integration settings."
            )
            retry_at = _stamp(current + timedelta(hours=1))
            with _connect(db_path) as db:
                db.execute(
                    """UPDATE bing_sync_schedules
                       SET last_error = ?, next_run_at = ?, worker_id = NULL,
                           lease_expires_at = NULL, updated_at = ?
                       WHERE id = ? AND worker_id = ?""",
                    (error, retry_at, success_at, row["id"], worker),
                )
    return attempted

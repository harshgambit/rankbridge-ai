"""Background Google Search Console refreshes for opted-in tenant schedules."""
from __future__ import annotations

import json
import math
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import httpx

from .google_search_console import (
    GOOGLE_ANALYTICS_ENDPOINT,
    GOOGLE_SITES_ENDPOINT,
    get_gsc_refresh_token,
)


def _connect(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path, timeout=30.0)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA busy_timeout = 30000")
    return db


def _stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _fetch_report(
    db: sqlite3.Connection, schedule: sqlite3.Row, *, now: datetime,
) -> dict:
    encryption_key = os.getenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", "")
    client_id = os.getenv("RANKBRIDGE_GSC_CLIENT_ID", "")
    client_secret = os.getenv("RANKBRIDGE_GSC_CLIENT_SECRET", "")
    if not encryption_key or not client_id or not client_secret:
        raise RuntimeError("Google Search Console integration is not configured.")
    refresh_token = get_gsc_refresh_token(
        db, organization_id=schedule["organization_id"],
        encryption_key=encryption_key,
    )
    if refresh_token is None:
        raise LookupError("Google Search Console is disconnected.")

    refreshed = httpx.post(
        "https://oauth2.googleapis.com/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            "client_secret": client_secret,
        },
        headers={"Accept": "application/json"},
        timeout=10.0,
        follow_redirects=False,
    )
    refreshed.raise_for_status()
    access_token = refreshed.json().get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise RuntimeError("Google token refresh did not return an access token.")
    headers = {"Authorization": "Bearer " + access_token, "Accept": "application/json"}

    sites = httpx.get(
        GOOGLE_SITES_ENDPOINT, headers=headers, timeout=10.0, follow_redirects=False,
    )
    sites.raise_for_status()
    entries = sites.json().get("siteEntry", [])
    property_entry = next(
        (item for item in entries if isinstance(item, dict)
         and item.get("siteUrl") == schedule["site_url"]),
        None,
    )
    if property_entry is None or property_entry.get("permissionLevel") != "siteOwner":
        raise PermissionError("The connected Google account no longer has owner access to this property.")

    end_date = now.date() - timedelta(days=3)
    start_date = end_date - timedelta(days=schedule["lookback_days"] - 1)
    query_url = (
        GOOGLE_ANALYTICS_ENDPOINT + "/" + quote(schedule["site_url"], safe="")
        + "/searchAnalytics/query"
    )
    result = httpx.post(
        query_url,
        headers=headers,
        json={
            "startDate": start_date.isoformat(),
            "endDate": end_date.isoformat(),
            "dimensions": ["date", schedule["dimension"]],
            "rowLimit": schedule["row_limit"],
            "dataState": "final",
        },
        timeout=20.0,
        follow_redirects=False,
    )
    result.raise_for_status()
    raw_rows = result.json().get("rows", [])

    rows = []
    clicks = impressions = weighted_position = 0.0
    for item in raw_rows:
        keys = item.get("keys", []) if isinstance(item, dict) else []
        if len(keys) != 2:
            continue
        try:
            row_clicks = float(item.get("clicks", 0))
            row_impressions = float(item.get("impressions", 0))
            position = float(item.get("position", 0))
            ctr = float(item.get("ctr", 0))
        except (TypeError, ValueError):
            continue
        if not all(math.isfinite(value) and value >= 0 for value in (
            row_clicks, row_impressions, position, ctr,
        )):
            continue
        rows.append({
            "date": str(keys[0]),
            schedule["dimension"]: str(keys[1]),
            "clicks": row_clicks,
            "impressions": row_impressions,
            "ctr": min(1.0, ctr),
            "position": position,
        })
        clicks += row_clicks
        impressions += row_impressions
        weighted_position += position * row_impressions
    rows.sort(key=lambda item: (item["impressions"], item["clicks"]), reverse=True)
    return {
        "source": "Google Search Console Search Analytics API (scheduled)",
        "site_url": schedule["site_url"],
        "start_date": start_date.isoformat(),
        "end_date": end_date.isoformat(),
        "dimension": schedule["dimension"],
        "rows_returned": len(rows),
        "row_limit": schedule["row_limit"],
        "possibly_truncated": len(rows) >= schedule["row_limit"],
        "clicks": clicks,
        "impressions": impressions,
        "ctr": clicks / impressions if impressions else 0.0,
        "average_position": weighted_position / impressions if impressions else 0.0,
        "rows": rows,
    }


def process_due_gsc_schedules(
    db_path: str, *, worker_id: str | None = None,
    now: datetime | None = None, limit: int = 1,
) -> int:
    """Claim and execute due schedules, returning the number attempted."""
    if not all(os.getenv(name) for name in (
        "RANKBRIDGE_TOKEN_ENCRYPTION_KEY",
        "RANKBRIDGE_GSC_CLIENT_ID",
        "RANKBRIDGE_GSC_CLIENT_SECRET",
    )):
        return 0
    current = now or datetime.now(timezone.utc)
    stamp = _stamp(current)
    worker = worker_id or "gsc-" + uuid.uuid4().hex
    attempted = 0
    for _ in range(max(1, min(limit, 20))):
        db = _connect(db_path)
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT * FROM gsc_sync_schedules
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
                """UPDATE gsc_sync_schedules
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
                report = _fetch_report(db, row, now=current)
            sync_id = str(uuid.uuid4())
            next_run = _stamp(current + timedelta(hours=row["frequency_hours"]))
            with _connect(db_path) as db:
                db.execute("BEGIN IMMEDIATE")
                still_owned = db.execute(
                    """SELECT 1 FROM gsc_sync_schedules
                       WHERE id = ? AND worker_id = ? AND enabled = 1""",
                    (row["id"], worker),
                ).fetchone()
                if still_owned is None:
                    # A paused schedule keeps its lease while the network call is in flight.
                    # Release that lease when the call returns; deleted or reconfigured rows
                    # are left untouched because their worker_id no longer matches.
                    db.execute(
                        """UPDATE gsc_sync_schedules
                           SET worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                           WHERE id = ? AND worker_id = ? AND enabled = 0""",
                        (success_at, row["id"], worker),
                    )
                    db.commit()
                    continue
                db.execute(
                    """INSERT INTO gsc_syncs
                       (id, organization_id, site_url, start_date, end_date, dimension,
                        report_json, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        sync_id, row["organization_id"], row["site_url"],
                        report["start_date"], report["end_date"], row["dimension"],
                        json.dumps(report, separators=(",", ":")), success_at,
                    ),
                )
                db.execute(
                    """UPDATE gsc_sync_schedules
                       SET last_run_at = ?, next_run_at = ?, last_error = NULL,
                           worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                       WHERE id = ? AND worker_id = ?""",
                    (success_at, next_run, success_at, row["id"], worker),
                )
                db.execute(
                    """INSERT INTO tenant_audit_events
                       (id, organization_id, actor_user_id, actor_key_id, action,
                        resource_type, resource_id, metadata_json, created_at)
                       VALUES (?, ?, ?, NULL, 'integration.google_search_console.scheduled_synced',
                               'gsc_sync', ?, ?, ?)""",
                    (
                        str(uuid.uuid4()), row["organization_id"], row["created_by_user_id"],
                        sync_id, json.dumps({
                            "schedule_id": row["id"], "site_url": row["site_url"],
                            "dimension": row["dimension"], "rows_returned": report["rows_returned"],
                        }, separators=(",", ":")), success_at,
                    ),
                )
                db.commit()
        except Exception as exc:
            # Never persist provider response bodies or tokens in operational logs.
            error = (
                "Google Search Console disconnected; reconnect the integration."
                if isinstance(exc, LookupError)
                else "Scheduled Search Console sync failed; check property access and integration settings."
            )
            retry_at = _stamp(current + timedelta(hours=1))
            with _connect(db_path) as db:
                db.execute(
                    """UPDATE gsc_sync_schedules
                       SET last_error = ?, next_run_at = ?, worker_id = NULL,
                           lease_expires_at = NULL, updated_at = ?
                       WHERE id = ? AND worker_id = ?""",
                    (error, retry_at, success_at, row["id"], worker),
                )
    return attempted

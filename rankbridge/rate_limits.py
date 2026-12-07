"""SQLite-backed request rate limiting for the single-node API deployment."""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitState:
    limit: int
    remaining: int
    reset_at: int


class RateLimitExceeded(Exception):
    def __init__(self, *, limit: int, retry_after: int, reset_at: int) -> None:
        self.limit = limit
        self.retry_after = max(1, retry_after)
        self.reset_at = reset_at
        super().__init__("Request rate limit exceeded.")


def consume_rate_limit(
    db: sqlite3.Connection,
    *,
    subject_type: str,
    subject_id: str,
    bucket: str,
    limit: int,
    window_seconds: int,
    now: int | float | None = None,
) -> RateLimitState:
    """Atomically consume one request from a fixed-window subject bucket."""
    if not subject_type or not subject_id or not bucket:
        raise ValueError("Rate-limit subject and bucket identifiers are required.")
    if limit < 1 or window_seconds < 1:
        raise ValueError("Rate limit and window duration must be positive.")

    current = int(time.time() if now is None else now)
    window_start = current - (current % window_seconds)
    reset_at = window_start + window_seconds

    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute(
            """SELECT request_count FROM api_rate_limits
               WHERE subject_type = ? AND subject_id = ? AND bucket = ?
                 AND window_start = ?""",
            (subject_type, subject_id, bucket, window_start),
        ).fetchone()
        count = int(row[0]) if row else 0
        if count >= limit:
            db.rollback()
            raise RateLimitExceeded(
                limit=limit,
                retry_after=reset_at - current,
                reset_at=reset_at,
            )

        count += 1
        db.execute(
            """INSERT INTO api_rate_limits
               (subject_type, subject_id, bucket, window_start, request_count, updated_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(subject_type, subject_id, bucket, window_start)
               DO UPDATE SET request_count = excluded.request_count,
                             updated_at = excluded.updated_at""",
            (subject_type, subject_id, bucket, window_start, count, str(current)),
        )
        db.execute(
            "DELETE FROM api_rate_limits WHERE window_start < ?",
            (current - 86_400,),
        )
        db.commit()
        return RateLimitState(
            limit=limit,
            remaining=limit - count,
            reset_at=reset_at,
        )
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise

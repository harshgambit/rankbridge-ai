"""Database connection boundary for RankBridge persistence backends.

The current supported backend is SQLite. Application modules should obtain
connections through this module (or a thin compatibility wrapper) so a future
PostgreSQL implementation can be introduced without changing business logic.
"""

from __future__ import annotations

import sqlite3


def connect_sqlite(
    database_path: str,
    *,
    timeout: float = 10.0,
    busy_timeout_ms: int | None = None,
) -> sqlite3.Connection:
    """Open a configured SQLite connection with consistent row/FK behavior."""
    connection = sqlite3.connect(database_path, timeout=timeout)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    if busy_timeout_ms is not None:
        if busy_timeout_ms < 0:
            connection.close()
            raise ValueError("busy_timeout_ms cannot be negative.")
        connection.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    return connection

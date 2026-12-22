"""Database connection boundary for RankBridge persistence backends.

SQLite remains the active application backend. PostgreSQL support starts with
an explicit connection primitive for migration and integration-test work; the
application must not select it until all repositories and migrations are ported.
"""

from __future__ import annotations

import sqlite3
from urllib.parse import urlsplit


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


def connect_postgres(database_url: str, *, connect_timeout: int = 5):
    """Open an explicit PostgreSQL connection using psycopg 3.

    This helper deliberately does not replace SQLite in the API or worker:
    their repositories still contain SQLite-specific SQL and schema setup.
    Callers must opt in with a PostgreSQL URL and install the optional postgres extra.
    """
    parsed = urlsplit(database_url)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        raise ValueError("database_url must be a PostgreSQL URL with a hostname.")
    if connect_timeout < 1 or connect_timeout > 60:
        raise ValueError("connect_timeout must be between 1 and 60 seconds.")
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL connections require the optional postgres extra."
        ) from exc
    return psycopg.connect(
        database_url,
        connect_timeout=connect_timeout,
        row_factory=dict_row,
        application_name="rankbridge-ai",
    )


def resolve_application_backend(value: str | None = None) -> str:
    """Validate the requested application backend without silently falling back.

    PostgreSQL migrations and low-level connection primitives exist, but API,
    worker and feature repositories are not yet PostgreSQL-compatible. Refuse
    PostgreSQL selection until that runtime conversion is complete.
    """
    import os

    backend = (value if value is not None else os.getenv("RANKBRIDGE_DATABASE_BACKEND", "sqlite"))
    backend = backend.strip().lower()
    if backend not in {"sqlite", "postgres"}:
        raise RuntimeError(
            "RANKBRIDGE_DATABASE_BACKEND must be either 'sqlite' or 'postgres'."
        )
    if backend == "postgres":
        raise RuntimeError(
            "PostgreSQL is not yet supported by the RankBridge API/worker runtime. "
            "The schema and queue foundations are available, but repositories and "
            "runtime integration are still SQLite-only. Keep "
            "RANKBRIDGE_DATABASE_BACKEND=sqlite until a future release enables PostgreSQL."
        )
    return backend

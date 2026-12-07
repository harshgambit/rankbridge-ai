"""Safe SQLite backup, restore and integrity-check helpers."""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from uuid import uuid4


def _readonly_connection(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    return sqlite3.connect(uri, uri=True)


def _integrity_check(connection: sqlite3.Connection) -> None:
    row = connection.execute("PRAGMA integrity_check").fetchone()
    if not row or row[0] != "ok":
        detail = row[0] if row else "no result"
        raise sqlite3.DatabaseError(f"SQLite integrity check failed: {detail}")


def _atomic_copy(source: Path, destination: Path, *, overwrite: bool) -> Path:
    source = source.expanduser()
    destination = destination.expanduser()

    if not source.is_file():
        raise FileNotFoundError(f"SQLite source file not found: {source}")
    if source.resolve() == destination.resolve():
        raise ValueError("Source and destination must be different files.")
    if destination.exists() and not overwrite:
        raise FileExistsError(
            f"Destination already exists: {destination}. Use --overwrite to replace it."
        )

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(
        f".{destination.name}.{uuid4().hex}.tmp"
    )
    try:
        with closing(_readonly_connection(source)) as source_db:
            with closing(sqlite3.connect(temporary)) as destination_db:
                source_db.backup(destination_db)
                destination_db.commit()
                _integrity_check(destination_db)
        # Backups contain tenant data and encrypted integration credentials.
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            if os.name != "nt":
                raise
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise

    return destination


def backup_database(
    source: Path,
    destination: Path,
    *,
    overwrite: bool = False,
) -> Path:
    """Create a consistent online backup using SQLite's backup API."""
    return _atomic_copy(Path(source), Path(destination), overwrite=overwrite)


def restore_database(
    backup: Path,
    destination: Path,
    *,
    overwrite: bool = False,
) -> Path:
    """Restore a verified backup atomically to a database path."""
    return _atomic_copy(Path(backup), Path(destination), overwrite=overwrite)


def check_database(path: Path) -> dict[str, int | str]:
    """Run SQLite integrity_check and return basic database metadata."""
    database = Path(path).expanduser()
    if not database.is_file():
        raise FileNotFoundError(f"SQLite database not found: {database}")

    with closing(_readonly_connection(database)) as connection:
        _integrity_check(connection)
        table_count = connection.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'"
        ).fetchone()[0]

    return {"integrity": "ok", "table_count": int(table_count)}

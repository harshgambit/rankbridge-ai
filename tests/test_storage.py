import sqlite3

import pytest

from rankbridge.storage import connect_sqlite


def test_connect_sqlite_configures_rows_and_foreign_keys(tmp_path):
    connection = connect_sqlite(str(tmp_path / "storage.sqlite3"))
    try:
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert isinstance(connection.execute("SELECT 1 AS value").fetchone(), sqlite3.Row)
    finally:
        connection.close()


def test_connect_sqlite_applies_worker_busy_timeout(tmp_path):
    connection = connect_sqlite(
        str(tmp_path / "worker.sqlite3"),
        timeout=30.0,
        busy_timeout_ms=30000,
    )
    try:
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
    finally:
        connection.close()


def test_connect_sqlite_rejects_negative_busy_timeout(tmp_path):
    with pytest.raises(ValueError, match="cannot be negative"):
        connect_sqlite(str(tmp_path / "invalid.sqlite3"), busy_timeout_ms=-1)

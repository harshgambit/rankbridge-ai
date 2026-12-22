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


def test_application_backend_defaults_to_sqlite(monkeypatch):
    from rankbridge.storage import resolve_application_backend

    monkeypatch.delenv("RANKBRIDGE_DATABASE_BACKEND", raising=False)
    assert resolve_application_backend() == "sqlite"


@pytest.mark.parametrize("backend", ["sqlite", "SQLITE"])
def test_application_backend_accepts_sqlite(backend):
    from rankbridge.storage import resolve_application_backend

    assert resolve_application_backend(backend) == "sqlite"


def test_application_backend_rejects_unknown_value():
    from rankbridge.storage import resolve_application_backend

    with pytest.raises(RuntimeError, match="must be either"):
        resolve_application_backend("mysql")


def test_application_backend_refuses_unfinished_postgres_runtime():
    from rankbridge.storage import resolve_application_backend

    with pytest.raises(RuntimeError, match="not yet supported"):
        resolve_application_backend("postgres")


def test_api_refuses_postgres_backend_before_database_initialization(tmp_path, monkeypatch):
    from rankbridge import api

    monkeypatch.setenv("RANKBRIDGE_DATABASE_BACKEND", "postgres")
    with pytest.raises(RuntimeError, match="not yet supported"):
        api.create_app(api_key="test-api-key-with-at-least-24-characters",
                       database_path=str(tmp_path / "must-not-be-created.sqlite3"))
    assert not (tmp_path / "must-not-be-created.sqlite3").exists()

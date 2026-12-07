import os
import sqlite3
from pathlib import Path

import pytest

from rankbridge.db_backup import backup_database, check_database, restore_database
from typer.testing import CliRunner
from rankbridge.cli import app


def create_database(path: Path, *, value: str = "original") -> None:
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS sample (value TEXT NOT NULL)")
        connection.execute("DELETE FROM sample")
        connection.execute("INSERT INTO sample(value) VALUES (?)", (value,))


def read_value(path: Path) -> str:
    with sqlite3.connect(path) as connection:
        return connection.execute("SELECT value FROM sample").fetchone()[0]


def test_backup_preserves_committed_wal_data_and_checks_integrity(tmp_path):
    source = tmp_path / "source.sqlite3"
    backup = tmp_path / "backups" / "source-backup.sqlite3"
    create_database(source, value="committed in WAL")

    with sqlite3.connect(source) as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("INSERT INTO sample(value) VALUES ('second committed row')")

    result = backup_database(source, backup)

    assert result == backup
    assert check_database(backup)["integrity"] == "ok"
    with sqlite3.connect(backup) as connection:
        rows = connection.execute("SELECT value FROM sample ORDER BY rowid").fetchall()
    assert rows == [("committed in WAL",), ("second committed row",)]


def test_backup_refuses_existing_destination_without_overwrite(tmp_path):
    source = tmp_path / "source.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    create_database(source)
    backup.write_text("do not replace", encoding="utf-8")

    with pytest.raises(FileExistsError):
        backup_database(source, backup)
    assert backup.read_text(encoding="utf-8") == "do not replace"

    backup_database(source, backup, overwrite=True)
    assert read_value(backup) == "original"


def test_backup_rejects_same_source_and_destination(tmp_path):
    source = tmp_path / "source.sqlite3"
    create_database(source)
    with pytest.raises(ValueError, match="different files"):
        backup_database(source, source, overwrite=True)


def test_restore_requires_explicit_overwrite_and_restores_atomically(tmp_path):
    backup = tmp_path / "backup.sqlite3"
    target = tmp_path / "live.sqlite3"
    create_database(backup, value="from backup")
    create_database(target, value="current")

    with pytest.raises(FileExistsError):
        restore_database(backup, target)
    assert read_value(target) == "current"

    restore_database(backup, target, overwrite=True)
    assert read_value(target) == "from backup"
    assert check_database(target)["integrity"] == "ok"


def test_restore_rejects_invalid_backup_without_touching_target(tmp_path):
    backup = tmp_path / "invalid.sqlite3"
    target = tmp_path / "live.sqlite3"
    backup.write_text("not a sqlite database", encoding="utf-8")
    create_database(target, value="keep me")

    with pytest.raises(sqlite3.DatabaseError):
        restore_database(backup, target, overwrite=True)
    assert read_value(target) == "keep me"


def test_check_database_reports_table_count(tmp_path):
    database = tmp_path / "database.sqlite3"
    create_database(database)
    result = check_database(database)
    assert result == {"integrity": "ok", "table_count": 1}


@pytest.mark.skipif(os.name == "nt", reason="POSIX file mode bits are not portable to Windows")
def test_backup_file_permissions_are_private(tmp_path):
    source = tmp_path / "source.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    create_database(source)
    backup_database(source, backup)
    assert backup.stat().st_mode & 0o777 == 0o600


def test_cli_backup_check_and_restore_commands(tmp_path):
    source = tmp_path / "source.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    restored = tmp_path / "restored.sqlite3"
    create_database(source, value="from CLI")

    runner = CliRunner()
    backup_result = runner.invoke(app, [
        "db-backup", "--database", str(source), "--output", str(backup),
    ])
    assert backup_result.exit_code == 0, backup_result.output

    check_result = runner.invoke(app, ["db-check", "--database", str(backup)])
    assert check_result.exit_code == 0, check_result.output
    assert "integrity" in check_result.output.lower()

    restore_result = runner.invoke(app, [
        "db-restore", str(backup), "--database", str(restored),
    ])
    assert restore_result.exit_code == 0, restore_result.output
    assert read_value(restored) == "from CLI"

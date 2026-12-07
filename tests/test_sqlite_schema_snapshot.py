import json
import sqlite3

from rankbridge.sqlite_schema import initialize_database
from rankbridge.sqlite_schema_snapshot import (
    inspect_sqlite_schema,
    serialize_sqlite_schema,
)


def test_schema_snapshot_captures_full_metadata_without_application_rows(tmp_path):
    database_path = str(tmp_path / "snapshot.sqlite3")
    initialize_database(database_path)

    with sqlite3.connect(database_path) as db:
        snapshot = inspect_sqlite_schema(db)
        serialized = serialize_sqlite_schema(snapshot)

    decoded = json.loads(serialized)
    tables = {table["name"]: table for table in decoded["tables"]}

    assert decoded["format_version"] == 1
    assert len(tables) == 30
    assert decoded["integrity_check"] == ["ok"]
    assert decoded["foreign_key_violations"] == []

    projects = tables["projects"]
    project_columns = {column["name"]: column for column in projects["columns"]}
    assert project_columns["id"]["pk"] == 1
    assert project_columns["name"]["notnull"] == 1
    assert "organization_id" in project_columns

    audits = tables["audits"]
    assert any(
        fk["table"] == "projects" and fk["on_delete"] == "CASCADE"
        for fk in audits["foreign_keys"]
    )
    assert any(
        index["name"] == "idx_audits_project_created"
        and [column["name"] for column in index["columns"] if column["key"]]
        == ["project_id", "created_at"]
        for index in audits["indexes"]
    )
    assert "'completed'" in audits["create_sql"]
    assert all("rows" not in table for table in decoded["tables"])
    assert serialized.endswith("\n")


def test_schema_snapshot_is_stable_after_idempotent_initialization(tmp_path):
    database_path = str(tmp_path / "stable.sqlite3")
    initialize_database(database_path)
    with sqlite3.connect(database_path) as db:
        first = serialize_sqlite_schema(inspect_sqlite_schema(db))

    initialize_database(database_path)
    with sqlite3.connect(database_path) as db:
        second = serialize_sqlite_schema(inspect_sqlite_schema(db))

    assert first == second


def test_schema_snapshot_reports_foreign_key_violations(tmp_path):
    database_path = str(tmp_path / "foreign-keys.sqlite3")
    with sqlite3.connect(database_path) as db:
        db.execute("PRAGMA foreign_keys = OFF")
        db.execute("CREATE TABLE parent (id TEXT PRIMARY KEY)")
        db.execute(
            "CREATE TABLE child (parent_id TEXT REFERENCES parent(id))"
        )
        db.execute("INSERT INTO child (parent_id) VALUES ('missing')")

    with sqlite3.connect(database_path) as db:
        snapshot = inspect_sqlite_schema(db)

    assert snapshot["foreign_key_violations"]
    assert snapshot["foreign_key_violations"][0][0] == "child"

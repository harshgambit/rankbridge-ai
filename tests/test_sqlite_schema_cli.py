"""End-to-end coverage for the schema snapshot command-line tools."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from rankbridge.sqlite_schema import initialize_database


ROOT = Path(__file__).resolve().parents[1]
EXPORT_SCRIPT = ROOT / "scripts" / "export_sqlite_schema.py"
COMPARE_SCRIPT = ROOT / "scripts" / "compare_sqlite_schema.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_export_cli_is_read_only_and_never_exports_application_rows(tmp_path):
    database = tmp_path / "rankbridge.sqlite3"
    initialize_database(str(database))
    secret_marker = "application-row-must-not-appear-in-schema-json"

    with sqlite3.connect(database) as db:
        db.execute(
            "INSERT INTO projects (id, name, base_url, created_at) VALUES (?, ?, ?, ?)",
            ("project-1", secret_marker, "https://example.test", "2026-01-01T00:00:00Z"),
        )

    result = _run(str(EXPORT_SCRIPT), str(database))

    assert result.returncode == 0, result.stderr
    snapshot = json.loads(result.stdout)
    assert len(snapshot["tables"]) == 31
    assert snapshot["integrity_check"] == ["ok"]
    assert snapshot["foreign_key_violations"] == []
    assert secret_marker not in result.stdout

    # The source row remains present after the exporter exits.
    with sqlite3.connect(database) as db:
        row = db.execute("SELECT name FROM projects WHERE id = ?", ("project-1",)).fetchone()
    assert row == (secret_marker,)


def test_export_and_compare_clis_report_a_real_schema_change(tmp_path):
    before_db = tmp_path / "before.sqlite3"
    after_db = tmp_path / "after.sqlite3"
    before_json = tmp_path / "before.json"
    after_json = tmp_path / "after.json"

    initialize_database(str(before_db))
    initialize_database(str(after_db))
    with sqlite3.connect(after_db) as db:
        db.execute(
            "CREATE TABLE integration_probe (id INTEGER PRIMARY KEY, value TEXT NOT NULL)"
        )

    before_export = _run(str(EXPORT_SCRIPT), str(before_db))
    after_export = _run(str(EXPORT_SCRIPT), str(after_db))
    assert before_export.returncode == 0, before_export.stderr
    assert after_export.returncode == 0, after_export.stderr
    before_json.write_text(before_export.stdout, encoding="utf-8")
    after_json.write_text(after_export.stdout, encoding="utf-8")

    comparison = _run(str(COMPARE_SCRIPT), str(before_json), str(after_json))

    assert comparison.returncode == 0, comparison.stderr
    diff = json.loads(comparison.stdout)
    assert [table["name"] for table in diff["tables"]["added"]] == [
        "integration_probe"
    ]
    assert diff["tables"]["removed"] == []
    assert diff["tables"]["changed"] == []

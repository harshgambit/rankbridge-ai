"""Export SQLite schema metadata without exporting application data.

Usage:
    python scripts/export_sqlite_schema.py path/to/rankbridge.sqlite3
"""
from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path
from urllib.parse import quote

from rankbridge.sqlite_schema_snapshot import inspect_sqlite_schema, serialize_sqlite_schema


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path, help="Existing SQLite database file")
    args = parser.parse_args()

    database = args.database.resolve()
    if not database.is_file():
        parser.error(f"database file does not exist: {database}")

    uri = f"file:{quote(str(database))}?mode=ro"
    with sqlite3.connect(uri, uri=True) as db:
        snapshot = inspect_sqlite_schema(db)

    print(serialize_sqlite_schema(snapshot), end="")
    if snapshot["integrity_check"] != ["ok"]:
        return 2
    if snapshot["foreign_key_violations"]:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

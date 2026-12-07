"""Read-only, deterministic introspection of a SQLite database schema.

The snapshot contains schema metadata only; it never reads application rows.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any


def _dict_rows(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(row) for row in rows]


def inspect_sqlite_schema(db: sqlite3.Connection) -> dict[str, Any]:
    """Return a deterministic description of tables, columns, constraints and indexes."""
    db.row_factory = sqlite3.Row
    objects = db.execute(
        """
        SELECT type, name, tbl_name, sql
        FROM sqlite_master
        WHERE type IN ('table', 'view', 'trigger')
          AND name NOT LIKE 'sqlite_%'
        ORDER BY type, name
        """
    ).fetchall()

    table_sql = {
        row["name"]: row["sql"]
        for row in objects
        if row["type"] == "table"
    }
    tables: list[dict[str, Any]] = []
    for table_name in sorted(table_sql):
        # Table names come from sqlite_master, not user input. Quote them as
        # identifiers so unusual but valid names remain safe to inspect.
        quoted = '"' + table_name.replace('"', '""') + '"'
        columns = _dict_rows(db.execute(f"PRAGMA table_xinfo({quoted})").fetchall())
        foreign_keys = _dict_rows(db.execute(f"PRAGMA foreign_key_list({quoted})").fetchall())
        index_rows = db.execute(f"PRAGMA index_list({quoted})").fetchall()
        indexes: list[dict[str, Any]] = []
        for index_row in sorted(index_rows, key=lambda item: item["name"]):
            index_name = index_row["name"]
            index_quoted = '"' + index_name.replace('"', '""') + '"'
            index_columns = _dict_rows(
                db.execute(f"PRAGMA index_xinfo({index_quoted})").fetchall()
            )
            index_sql_row = db.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?",
                (index_name,),
            ).fetchone()
            indexes.append({
                "name": index_name,
                "unique": bool(index_row["unique"]),
                "origin": index_row["origin"],
                "partial": bool(index_row["partial"]),
                "columns": index_columns,
                "create_sql": index_sql_row["sql"] if index_sql_row else None,
            })
        tables.append({
            "name": table_name,
            "create_sql": table_sql[table_name],
            "columns": columns,
            "foreign_keys": sorted(
                foreign_keys,
                key=lambda item: (item["id"], item["seq"]),
            ),
            "indexes": indexes,
        })

    return {
        "format_version": 1,
        "user_version": db.execute("PRAGMA user_version").fetchone()[0],
        "tables": tables,
        "views": [
            {"name": row["name"], "create_sql": row["sql"]}
            for row in objects if row["type"] == "view"
        ],
        "triggers": [
            {
                "name": row["name"],
                "table": row["tbl_name"],
                "create_sql": row["sql"],
            }
            for row in objects if row["type"] == "trigger"
        ],
        "integrity_check": [row[0] for row in db.execute("PRAGMA integrity_check")],
        "foreign_key_violations": [
            list(row) for row in db.execute("PRAGMA foreign_key_check")
        ],
    }


def serialize_sqlite_schema(snapshot: dict[str, Any]) -> str:
    """Serialize a schema snapshot with stable key and collection ordering."""
    return json.dumps(snapshot, indent=2, sort_keys=True) + "\n"

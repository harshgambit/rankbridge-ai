"""Compare two schema-only SQLite snapshots without accessing a database."""
from __future__ import annotations

import json
from typing import Any, Callable


def _stable_key(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _collection_diff(
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
    key: Callable[[dict[str, Any]], str],
) -> dict[str, list[dict[str, Any]]]:
    old = {key(item): item for item in before}
    new = {key(item): item for item in after}
    added = [new[name] for name in sorted(new.keys() - old.keys())]
    removed = [old[name] for name in sorted(old.keys() - new.keys())]
    changed = [
        {"key": name, "before": old[name], "after": new[name]}
        for name in sorted(old.keys() & new.keys())
        if old[name] != new[name]
    ]
    return {"added": added, "removed": removed, "changed": changed}


def _named_diff(before: list[dict[str, Any]], after: list[dict[str, Any]]) -> dict[str, Any]:
    return _collection_diff(before, after, lambda item: str(item["name"]))


def _table_diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    if before.get("create_sql") != after.get("create_sql"):
        changes["create_sql"] = {
            "before": before.get("create_sql"),
            "after": after.get("create_sql"),
        }
    for field in ("columns", "indexes"):
        difference = _named_diff(before.get(field, []), after.get(field, []))
        if any(difference.values()):
            changes[field] = difference

    foreign_keys = _collection_diff(
        before.get("foreign_keys", []),
        after.get("foreign_keys", []),
        _stable_key,
    )
    if any(foreign_keys.values()):
        changes["foreign_keys"] = foreign_keys
    return changes


def compare_sqlite_schema(
    before: dict[str, Any], after: dict[str, Any]
) -> dict[str, Any]:
    """Return deterministic added, removed and changed schema metadata."""
    old_tables = {item["name"]: item for item in before.get("tables", [])}
    new_tables = {item["name"]: item for item in after.get("tables", [])}
    added_tables = [new_tables[name] for name in sorted(new_tables.keys() - old_tables.keys())]
    removed_tables = [old_tables[name] for name in sorted(old_tables.keys() - new_tables.keys())]
    changed_tables = []
    for name in sorted(old_tables.keys() & new_tables.keys()):
        changes = _table_diff(old_tables[name], new_tables[name])
        if changes:
            changed_tables.append({"name": name, "changes": changes})

    result: dict[str, Any] = {
        "format_version": 1,
        "before_format_version": before.get("format_version"),
        "after_format_version": after.get("format_version"),
        "user_version": {
            "before": before.get("user_version"),
            "after": after.get("user_version"),
        },
        "tables": {
            "added": added_tables,
            "removed": removed_tables,
            "changed": changed_tables,
        },
        "views": _named_diff(before.get("views", []), after.get("views", [])),
        "triggers": _named_diff(before.get("triggers", []), after.get("triggers", [])),
    }
    return result


def serialize_schema_diff(diff: dict[str, Any]) -> str:
    """Serialize a schema diff as stable, readable JSON."""
    return json.dumps(diff, indent=2, sort_keys=True) + "\n"

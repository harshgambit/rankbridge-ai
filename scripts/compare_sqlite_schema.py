"""Compare two previously exported SQLite schema snapshots.

Usage:
    python scripts/compare_sqlite_schema.py before.json after.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from rankbridge.sqlite_schema_diff import compare_sqlite_schema, serialize_schema_diff


def _load_snapshot(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read snapshot {path}: {exc}") from exc
    if not isinstance(value, dict) or not isinstance(value.get("tables"), list):
        raise ValueError(f"invalid schema snapshot: {path}")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path, help="Earlier exported schema JSON")
    parser.add_argument("after", type=Path, help="Later exported schema JSON")
    args = parser.parse_args()

    try:
        before = _load_snapshot(args.before)
        after = _load_snapshot(args.after)
    except ValueError as exc:
        parser.error(str(exc))

    print(serialize_schema_diff(compare_sqlite_schema(before, after)), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

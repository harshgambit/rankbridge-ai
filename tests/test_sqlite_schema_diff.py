import json

from rankbridge.sqlite_schema_diff import compare_sqlite_schema, serialize_schema_diff


def _snapshot():
    return {
        "format_version": 1,
        "user_version": 0,
        "tables": [{
            "name": "pages",
            "create_sql": "CREATE TABLE pages (id INTEGER PRIMARY KEY, title TEXT)",
            "columns": [
                {"name": "id", "type": "INTEGER", "notnull": 0},
                {"name": "title", "type": "TEXT", "notnull": 0},
            ],
            "foreign_keys": [],
            "indexes": [],
        }],
        "views": [],
        "triggers": [],
    }


def test_schema_diff_reports_added_removed_and_changed_columns_and_tables():
    before = _snapshot()
    after = _snapshot()
    after["user_version"] = 2
    after["tables"][0]["columns"][1]["notnull"] = 1
    after["tables"][0]["columns"].append(
        {"name": "description", "type": "TEXT", "notnull": 0}
    )
    after["tables"].append({
        "name": "new_table",
        "create_sql": "CREATE TABLE new_table (id INTEGER)",
        "columns": [{"name": "id", "type": "INTEGER"}],
        "foreign_keys": [],
        "indexes": [],
    })
    before["tables"].append({
        "name": "retired_table",
        "create_sql": "CREATE TABLE retired_table (id INTEGER)",
        "columns": [{"name": "id", "type": "INTEGER"}],
        "foreign_keys": [],
        "indexes": [],
    })

    diff = compare_sqlite_schema(before, after)

    assert diff["user_version"] == {"before": 0, "after": 2}
    assert [item["name"] for item in diff["tables"]["added"]] == ["new_table"]
    assert [item["name"] for item in diff["tables"]["removed"]] == ["retired_table"]
    page_changes = diff["tables"]["changed"][0]["changes"]["columns"]
    assert [item["name"] for item in page_changes["added"]] == ["description"]
    assert page_changes["changed"][0]["key"] == "title"


def test_schema_diff_detects_index_foreign_key_view_and_trigger_changes():
    before = _snapshot()
    after = _snapshot()
    after["tables"][0]["indexes"] = [{
        "name": "idx_pages_title", "unique": 0, "columns": [{"name": "title"}]
    }]
    after["tables"][0]["foreign_keys"] = [{
        "id": 0, "seq": 0, "table": "sites", "from": "site_id", "to": "id"
    }]
    after["views"] = [{"name": "published_pages", "create_sql": "CREATE VIEW published_pages AS SELECT 1"}]
    after["triggers"] = [{"name": "pages_insert", "table": "pages", "create_sql": "CREATE TRIGGER pages_insert"}]

    diff = compare_sqlite_schema(before, after)

    assert diff["tables"]["changed"][0]["changes"]["indexes"]["added"][0]["name"] == "idx_pages_title"
    assert diff["tables"]["changed"][0]["changes"]["foreign_keys"]["added"]
    assert diff["views"]["added"][0]["name"] == "published_pages"
    assert diff["triggers"]["added"][0]["name"] == "pages_insert"


def test_schema_diff_serialization_is_deterministic():
    before = _snapshot()
    after = _snapshot()
    after["tables"][0]["columns"].append({"name": "z", "type": "TEXT"})
    after["tables"][0]["columns"].append({"name": "a", "type": "TEXT"})

    first = serialize_schema_diff(compare_sqlite_schema(before, after))
    second = serialize_schema_diff(compare_sqlite_schema(before, after))

    assert first == second
    assert json.loads(first)["tables"]["changed"]
    assert first.endswith("\\n")

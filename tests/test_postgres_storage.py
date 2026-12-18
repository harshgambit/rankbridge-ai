import os
import uuid

import pytest

from rankbridge.storage import connect_postgres


def test_connect_postgres_rejects_non_postgres_urls():
    with pytest.raises(ValueError, match="PostgreSQL URL"):
        connect_postgres("sqlite:///rankbridge.db")


def test_connect_postgres_rejects_invalid_timeout():
    with pytest.raises(ValueError, match="connect_timeout"):
        connect_postgres("postgresql://localhost/rankbridge", connect_timeout=0)


def test_postgres_connection_round_trip_and_transaction_rollback():
    database_url = os.getenv("RANKBRIDGE_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("Set RANKBRIDGE_TEST_POSTGRES_URL to run PostgreSQL integration tests.")

    import psycopg
    from psycopg import sql

    schema = "rb_test_" + uuid.uuid4().hex
    with psycopg.connect(database_url, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    try:
        options = f"-csearch_path={schema}"
        separator = "&" if "?" in database_url else "?"
        with connect_postgres(database_url + separator + "options=-c%20search_path%3D" + schema) as connection:
            connection.execute(
                "CREATE TABLE storage_probe (id integer PRIMARY KEY, value text NOT NULL)"
            )
            connection.execute(
                "INSERT INTO storage_probe (id, value) VALUES (%s, %s)",
                (1, "connected"),
            )
            row = connection.execute(
                "SELECT value FROM storage_probe WHERE id = %s", (1,)
            ).fetchone()
            assert row == {"value": "connected"}
            connection.rollback()
            assert connection.execute(
                "SELECT to_regclass('storage_probe') AS table_name"
            ).fetchone()["table_name"] is None
    finally:
        with psycopg.connect(database_url, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))

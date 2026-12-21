import os
import uuid

import pytest


def test_postgres_core_tenancy_migration_upgrade_and_downgrade():
    database_url = os.getenv("RANKBRIDGE_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("Set RANKBRIDGE_TEST_POSTGRES_URL to run PostgreSQL migration tests.")

    import psycopg
    from alembic import command
    from alembic.config import Config
    from psycopg import sql

    schema = "rb_migration_" + uuid.uuid4().hex
    with psycopg.connect(database_url, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    try:
        separator = "&" if "?" in database_url else "?"
        migration_url = database_url + separator + "options=-c%20search_path%3D" + schema
        config = Config("alembic.ini")
        config.set_main_option("sqlalchemy.url", migration_url.replace("%", "%%"))
        command.upgrade(config, "head")

        with psycopg.connect(database_url, options=f"-c search_path={schema}", autocommit=True) as connection:
            tables = {
                row["tablename"]
                for row in connection.execute(
                    "SELECT tablename FROM pg_tables WHERE schemaname = %s", (schema,)
                ).fetchall()
            }
            expected = {
                "alembic_version", "organizations", "users", "projects", "audits",
                "memberships", "tenant_api_keys", "tenant_audit_events",
                "api_rate_limits", "organization_invitations",
            }
            assert expected <= tables
            foreign_keys = connection.execute(
                "SELECT count(*) AS count FROM information_schema.table_constraints "
                "WHERE constraint_schema = %s AND constraint_type = 'FOREIGN KEY'",
                (schema,),
            ).fetchone()["count"]
            assert foreign_keys >= 8

        command.downgrade(config, "base")
        with psycopg.connect(database_url, options=f"-c search_path={schema}", autocommit=True) as connection:
            remaining = connection.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = %s "
                "AND tablename <> 'alembic_version'", (schema,)
            ).fetchall()
            assert remaining == []
    finally:
        with psycopg.connect(database_url, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))

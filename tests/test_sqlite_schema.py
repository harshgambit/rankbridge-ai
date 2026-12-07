import sqlite3

from rankbridge.sqlite_schema import initialize_database
from rankbridge.storage import connect_sqlite


def _table_names(db: sqlite3.Connection) -> set[str]:
    return {
        row["name"]
        for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }


def test_fresh_schema_initialization_is_complete_and_idempotent(tmp_path):
    database_path = str(tmp_path / "fresh" / "rankbridge.sqlite3")

    initialize_database(database_path)
    initialize_database(database_path)

    with connect_sqlite(database_path) as raw_db:
        tables = _table_names(raw_db)
        assert {
            "projects",
            "audits",
            "audit_queue",
            "audit_idempotency",
            "audit_progress",
            "audit_progress_events",
            "domain_verifications",
            "organizations",
            "users",
            "memberships",
            "tenant_api_keys",
            "tenant_audit_events",
            "api_rate_limits",
            "oidc_login_transactions",
            "browser_sessions",
            "gsc_oauth_states",
            "gsc_connections",
            "gsc_sync_schedules",
            "gsc_syncs",
            "bing_oauth_states",
            "bing_connections",
            "bing_syncs",
            "bing_sync_schedules",
            "wordpress_connections",
            "wordpress_post_locks",
            "wordpress_drafts",
            "wordpress_draft_executions",
            "fix_decisions",
            "ai_analyses",
            "visibility_imports",
        } <= tables
        assert raw_db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        domain_sql = raw_db.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'domain_verifications'"
        ).fetchone()["sql"]
        assert "'dns_txt'" in domain_sql
        indexes = {
            row["name"]
            for row in raw_db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }
        assert {
            "idx_audits_project_created",
            "idx_audit_queue_status_created",
            "idx_audit_idempotency_created",
            "idx_audit_progress_events_audit_id",
            "idx_domain_verifications_project",
            "idx_tenant_api_keys_org",
            "idx_tenant_events_org_created",
            "idx_api_rate_limits_window",
            "idx_projects_organization",
        } <= indexes
        assert raw_db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_schema_upgrade_preserves_legacy_verification_and_adds_cancel_flag(tmp_path):
    database_path = str(tmp_path / "legacy.sqlite3")
    with sqlite3.connect(database_path) as db:
        db.executescript(
            """
            CREATE TABLE projects (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE audits (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'failed')),
                created_at TEXT NOT NULL,
                finished_at TEXT,
                report_json TEXT,
                error TEXT
            );
            CREATE TABLE audit_queue (
                audit_id TEXT PRIMARY KEY REFERENCES audits(id) ON DELETE CASCADE,
                max_pages INTEGER NOT NULL,
                max_depth INTEGER NOT NULL,
                timeout REAL NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'failed')),
                attempt_count INTEGER NOT NULL DEFAULT 0,
                worker_id TEXT,
                lease_expires_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_error TEXT
            );
            CREATE TABLE domain_verifications (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                organization_id TEXT,
                hostname TEXT NOT NULL,
                origin TEXT NOT NULL,
                verification_path TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                method TEXT NOT NULL CHECK(method IN ('https_file')),
                status TEXT NOT NULL CHECK(status IN ('pending', 'verified', 'expired')),
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                verified_at TEXT
            );
            INSERT INTO projects VALUES ('project-1', 'Example', 'https://example.com', '2026-01-01');
            INSERT INTO audits VALUES ('audit-1', 'project-1', 'queued', '2026-01-01', NULL, NULL, NULL);
            INSERT INTO domain_verifications VALUES (
                'verification-1', 'project-1', NULL, 'example.com',
                'https://example.com', '/.well-known/rankbridge.txt',
                'token-hash', 'https_file', 'pending', '2026-01-01',
                '2026-01-02', NULL
            );
            """
        )

    initialize_database(database_path)

    with sqlite3.connect(database_path) as db:
        db.row_factory = sqlite3.Row
        verification = db.execute(
            "SELECT id, hostname, method FROM domain_verifications WHERE id = 'verification-1'"
        ).fetchone()
        assert tuple(verification) == ("verification-1", "example.com", "https_file")
        queue_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(audit_queue)")
        }
        assert "cancel_requested" in queue_columns
        assert db.execute(
            "SELECT cancel_requested FROM audit_queue WHERE audit_id = 'audit-1'"
        ).fetchone()[0] == 0

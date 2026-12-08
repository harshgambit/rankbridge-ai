"""Authoritative SQLite schema initialization for the API."""

from pathlib import Path
import sqlite3

from .browser_auth import initialize_browser_auth_schema
from .google_search_console import initialize_gsc_schema
from .storage import connect_sqlite
from .tenancy import initialize_tenant_schema
from .team_management import initialize_team_schema
from .wordpress import initialize_wordpress_schema


def _connect(db_path: str) -> sqlite3.Connection:
    return connect_sqlite(db_path, timeout=10.0)


def initialize_database(db_path: str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with _connect(db_path) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audits (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'failed')),
                created_at TEXT NOT NULL,
                finished_at TEXT,
                report_json TEXT,
                error TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audits_project_created
                ON audits(project_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS audit_queue (
                audit_id TEXT PRIMARY KEY REFERENCES audits(id) ON DELETE CASCADE,
                max_pages INTEGER NOT NULL,
                max_depth INTEGER NOT NULL,
                timeout REAL NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'failed')),
                attempt_count INTEGER NOT NULL DEFAULT 0,
                cancel_requested INTEGER NOT NULL DEFAULT 0,
                worker_id TEXT,
                lease_expires_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_error TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audit_queue_status_created
                ON audit_queue(status, created_at ASC);
            CREATE TABLE IF NOT EXISTS audit_idempotency (
                owner_scope TEXT NOT NULL,
                key_hash TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                PRIMARY KEY (owner_scope, key_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_audit_idempotency_created
                ON audit_idempotency(created_at);
            CREATE TABLE IF NOT EXISTS audit_progress (
                audit_id TEXT PRIMARY KEY REFERENCES audits(id) ON DELETE CASCADE,
                stage TEXT NOT NULL DEFAULT 'queued',
                pages_crawled INTEGER NOT NULL DEFAULT 0,
                pages_skipped INTEGER NOT NULL DEFAULT 0,
                pages_discovered INTEGER,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_progress_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
                stage TEXT NOT NULL,
                pages_crawled INTEGER NOT NULL DEFAULT 0,
                pages_skipped INTEGER NOT NULL DEFAULT 0,
                pages_discovered INTEGER,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_progress_events_audit_id
                ON audit_progress_events(audit_id, id ASC);
            CREATE TABLE IF NOT EXISTS domain_verifications (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                organization_id TEXT,
                hostname TEXT NOT NULL,
                origin TEXT NOT NULL,
                verification_path TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                method TEXT NOT NULL CHECK(method IN ('https_file', 'dns_txt')),
                status TEXT NOT NULL CHECK(status IN ('pending', 'verified', 'expired')),
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                verified_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_domain_verifications_project
                ON domain_verifications(project_id, created_at DESC);
        """)
        domain_schema = db.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'domain_verifications'"
        ).fetchone()
        if domain_schema and "'dns_txt'" not in (domain_schema["sql"] or ""):
            # Expand the method CHECK constraint for databases created before DNS TXT support.
            db.execute("DROP INDEX IF EXISTS idx_domain_verifications_project")
            db.execute("ALTER TABLE domain_verifications RENAME TO domain_verifications_legacy")
            db.execute("""
                CREATE TABLE domain_verifications (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    organization_id TEXT,
                    hostname TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    verification_path TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    method TEXT NOT NULL CHECK(method IN ('https_file', 'dns_txt')),
                    status TEXT NOT NULL CHECK(status IN ('pending', 'verified', 'expired')),
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    verified_at TEXT
                )
            """)
            db.execute(
                """INSERT INTO domain_verifications
                   SELECT id, project_id, organization_id, hostname, origin,
                          verification_path, token_hash, method, status,
                          created_at, expires_at, verified_at
                   FROM domain_verifications_legacy"""
            )
            db.execute("DROP TABLE domain_verifications_legacy")
            db.execute(
                """CREATE INDEX IF NOT EXISTS idx_domain_verifications_project
                   ON domain_verifications(project_id, created_at DESC)"""
            )
        queue_columns = {row["name"] for row in db.execute("PRAGMA table_info(audit_queue)")}
        if "cancel_requested" not in queue_columns:
            db.execute("ALTER TABLE audit_queue ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0")
        db.execute(
            """INSERT OR IGNORE INTO audit_queue
               (audit_id, max_pages, max_depth, timeout, status, attempt_count,
                created_at, updated_at)
               SELECT id, 30, 2, 10.0, 'queued', 0, created_at, created_at
               FROM audits WHERE status IN ('queued', 'running')"""
        )
        db.execute(
            """UPDATE audits SET status = 'queued', finished_at = NULL
               WHERE status = 'running' AND id IN (
                 SELECT audit_id FROM audit_queue WHERE status = 'queued'
               )"""
        )
        initialize_tenant_schema(db)
        initialize_team_schema(db)
        initialize_browser_auth_schema(db)
        initialize_gsc_schema(db)
        from .bing_webmaster import initialize_bing_schema
        initialize_bing_schema(db)
        initialize_wordpress_schema(db)
        db.execute("""
            CREATE TABLE IF NOT EXISTS wordpress_drafts (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                site_url TEXT NOT NULL,
                post_id INTEGER NOT NULL,
                post_link TEXT NOT NULL,
                audit_id TEXT NOT NULL,
                current_title TEXT NOT NULL,
                current_excerpt TEXT NOT NULL,
                proposed_title TEXT NOT NULL,
                proposed_excerpt TEXT NOT NULL,
                rationale TEXT NOT NULL,
                based_on_codes_json TEXT NOT NULL,
                limitations_json TEXT NOT NULL,
                provider_model TEXT NOT NULL,
                decision TEXT NOT NULL DEFAULT 'pending'
                    CHECK(decision IN ('pending', 'approved', 'rejected')),
                decision_comment TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_wordpress_drafts_org_created
            ON wordpress_drafts(organization_id, created_at DESC)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS wordpress_draft_executions (
                draft_id TEXT PRIMARY KEY REFERENCES wordpress_drafts(id) ON DELETE CASCADE,
                organization_id TEXT NOT NULL,
                post_id INTEGER NOT NULL,
                before_title TEXT NOT NULL,
                before_excerpt TEXT NOT NULL,
                after_title TEXT NOT NULL,
                after_excerpt TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN (
                    'applying', 'applied', 'rolling_back', 'rolled_back', 'needs_reconciliation'
                )),
                applied_at TEXT NOT NULL,
                rolled_back_at TEXT,
                actor_user_id TEXT
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_wordpress_draft_executions_org
            ON wordpress_draft_executions(organization_id, applied_at DESC)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS gsc_syncs (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                site_url TEXT NOT NULL,
                start_date TEXT NOT NULL,
                end_date TEXT NOT NULL,
                dimension TEXT NOT NULL,
                report_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_gsc_syncs_org_created
            ON gsc_syncs(organization_id, created_at DESC)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS fix_decisions (
                proposal_id TEXT PRIMARY KEY,
                audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
                organization_id TEXT,
                actor_user_id TEXT,
                decision TEXT NOT NULL CHECK(decision IN ('approved', 'rejected', 'pending')),
                comment TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_fix_decisions_audit
            ON fix_decisions(audit_id, updated_at DESC)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS ai_analyses (
                id TEXT PRIMARY KEY,
                organization_id TEXT,
                audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
                analysis_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_ai_analyses_audit_created
            ON ai_analyses(audit_id, created_at DESC)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS visibility_imports (
                id TEXT PRIMARY KEY,
                organization_id TEXT,
                source_name TEXT NOT NULL,
                report_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_visibility_org_created
            ON visibility_imports(organization_id, created_at DESC)
        """)

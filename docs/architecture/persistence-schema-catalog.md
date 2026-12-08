# Persistence schema catalog

**Status:** cataloged from the current `main` branch after PR #70. SQLite schema initialization now has one authoritative entry point in `rankbridge/sqlite_schema.py`; this catalog remains a source inventory, not a PostgreSQL schema or a migration baseline. SQLite remains the only supported application database.

## Table ownership

The current schema is initialized at runtime by `rankbridge/sqlite_schema.py`,
which coordinates SQLite-specific schema owners. `rankbridge.api` retains a
compatibility import alias for application startup; duplicate shadowed API
initializer definitions were removed in PR #70.

| Owner | Tables | Notes |
|---|---|---|
| `rankbridge/api.py` | `projects`, `audits`, `audit_queue`, `audit_idempotency`, `audit_progress`, `audit_progress_events`, `domain_verifications`, `wordpress_drafts`, `wordpress_draft_executions`, `gsc_syncs`, `fix_decisions`, `ai_analyses`, `visibility_imports` | Main application data, audit lifecycle, reports, review workflows and imported visibility data. The initializer also contains compatibility changes for `audit_queue.cancel_requested` and a table rebuild for `domain_verifications`. |
| `rankbridge/tenancy.py` | `organizations`, `users`, `memberships`, `tenant_api_keys`, `tenant_audit_events`, `api_rate_limits` | Tenant identity, membership, API credentials, activity and SQLite-backed limits. Adds `projects.organization_id` and its index to the API-owned `projects` table. |
| `rankbridge/browser_auth.py` | `oidc_login_transactions`, `browser_sessions` | One-time OIDC transactions and browser sessions. |
| `rankbridge/google_search_console.py` | `gsc_oauth_states`, `gsc_connections`, `gsc_sync_schedules` | OAuth state, encrypted provider connections and scheduled sync metadata. |
| `rankbridge/bing_webmaster.py` | `bing_oauth_states`, `bing_connections`, `bing_syncs`, `bing_sync_schedules` | Bing OAuth, connection, sync history and schedule metadata. |
| `rankbridge/wordpress.py` | `wordpress_connections`, `wordpress_post_locks` | WordPress credentials and per-post write coordination. The initializer adds the `write_enabled` compatibility column to `wordpress_connections`. |

The API table list above contains 13 tables; the module-owned lists contain a
further 18 tables (31 tables total). This count excludes indexes and columns added to tables
owned by another module.

## Cross-module schema dependencies

- `tenancy.py` alters `projects`, which is created by `api.py`.
- API startup coordinates schema initialization across tenancy, browser auth,
  Google Search Console, Bing Webmaster and WordPress modules.
- Some modules still perform additive compatibility DDL at startup. A
  PostgreSQL migration must represent the final intended schema directly,
  rather than mechanically porting these SQLite upgrade snippets.
- `rankbridge/db_backup.py` is a SQLite-specific operational adapter. Its
  file backup, integrity-check and restore behavior is not a portable schema
  migration mechanism.
- `rankbridge/rate_limits.py` and `rankbridge/worker.py` use the database
  connection but do not own additional independently initialized tables;
  the worker queue tables are initialized by the API schema.

## Capturing a schema snapshot

After creating or selecting a SQLite database, export its schema metadata from
the repository root:

```powershell
python scripts/export_sqlite_schema.py .\\data\\rankbridge.sqlite3 > .\\schema-before.json
```

The exporter opens the database in SQLite read-only mode. It records table DDL,
column metadata (including hidden/generated-column flags), foreign keys,
indexes and indexed columns, views, triggers, `PRAGMA user_version`, integrity
results and foreign-key violations. It does not export application rows.

The output is deterministic for an unchanged schema and can be reviewed or
compared in version control. Treat snapshots as potentially sensitive
operational metadata: custom object names and DDL may reveal implementation
details. A snapshot is evidence for migration design, not a migration script
or proof that two databases contain equivalent application data.

The exporter returns exit code 2 when SQLite's integrity check is not clean
and exit code 3 when foreign-key violations are present.

## Comparing schema snapshots

Export the later schema to a second file, then compare the two snapshots:

```powershell
python scripts/export_sqlite_schema.py .\\data\\rankbridge.sqlite3 > .\\schema-after.json
python scripts/compare_sqlite_schema.py .\\schema-before.json .\\schema-after.json
```

The comparison reports added, removed and changed tables, columns, indexes,
foreign keys, views and triggers, plus changes to `PRAGMA user_version`.
Output is deterministic JSON suitable for code review or CI artifacts. The
comparison reads only the two JSON files; it does not connect to either
database, modify snapshots or infer whether a change is safe to migrate.
Review destructive changes and data backfills manually.

## Migration preparation requirements

Before the first PostgreSQL revision is authored:

1. Capture every table's full columns, defaults, nullability, primary keys,
   foreign keys, unique constraints, checks and indexes from the active schema.
2. Record cross-module initialization order and compatibility upgrades so a
   fresh database and an existing SQLite database have a defined baseline.
3. Design PostgreSQL types and constraints explicitly, including JSON payloads,
   timestamps, boolean fields, tenant ownership and cascading relationships.
4. Add Alembic only alongside a real, reviewed first revision and tests against
   a real PostgreSQL service. Do not ship an empty migration history or make
   the app select PostgreSQL before all repositories support it.

## Explicit non-claims

This catalog does not implement migrations, PostgreSQL repositories, data
transfer, distributed queue claiming or multi-host support. SQLite remains
the default and supported backend; PostgreSQL work is still in preparation.

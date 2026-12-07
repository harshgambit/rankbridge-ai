# Persistence schema catalog

**Status:** cataloged from the current `main` branch after PR #68. This is a
source inventory, not a PostgreSQL schema or a migration baseline. SQLite
remains the only supported application database.

## Table ownership

The current schema is created at runtime by several SQLite-specific modules.
The active API schema initializer is the later `_initialize_database`
definition in `rankbridge/api.py`; an earlier shadowed definition remains in
the file and must not be treated as the active schema.

| Owner | Tables | Notes |
|---|---|---|
| `rankbridge/api.py` | `projects`, `audits`, `audit_queue`, `audit_idempotency`, `audit_progress`, `audit_progress_events`, `domain_verifications`, `wordpress_drafts`, `wordpress_draft_executions`, `gsc_syncs`, `fix_decisions`, `ai_analyses`, `visibility_imports` | Main application data, audit lifecycle, reports, review workflows and imported visibility data. The initializer also contains compatibility changes for `audit_queue.cancel_requested` and a table rebuild for `domain_verifications`. |
| `rankbridge/tenancy.py` | `organizations`, `users`, `memberships`, `tenant_api_keys`, `tenant_audit_events`, `api_rate_limits` | Tenant identity, membership, API credentials, activity and SQLite-backed limits. Adds `projects.organization_id` and its index to the API-owned `projects` table. |
| `rankbridge/browser_auth.py` | `oidc_login_transactions`, `browser_sessions` | One-time OIDC transactions and browser sessions. |
| `rankbridge/google_search_console.py` | `gsc_oauth_states`, `gsc_connections`, `gsc_sync_schedules` | OAuth state, encrypted provider connections and scheduled sync metadata. |
| `rankbridge/bing_webmaster.py` | `bing_oauth_states`, `bing_connections`, `bing_syncs`, `bing_sync_schedules` | Bing OAuth, connection, sync history and schedule metadata. |
| `rankbridge/wordpress.py` | `wordpress_connections`, `wordpress_post_locks` | WordPress credentials and per-post write coordination. The initializer adds the `write_enabled` compatibility column to `wordpress_connections`. |

The API table list above contains 13 tables; the module-owned lists contain a
further 17 tables (30 tables total). This count excludes indexes and columns added to tables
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

## Migration preparation requirements

Before the first PostgreSQL revision is authored:

1. Resolve the duplicate API initializer and establish one authoritative
   schema definition without changing current SQLite startup behavior.
2. Capture every table's full columns, defaults, nullability, primary keys,
   foreign keys, unique constraints, checks and indexes from the active schema.
3. Record cross-module initialization order and compatibility upgrades so a
   fresh database and an existing SQLite database have a defined baseline.
4. Design PostgreSQL types and constraints explicitly, including JSON payloads,
   timestamps, boolean fields, tenant ownership and cascading relationships.
5. Add Alembic only alongside a real, reviewed first revision and tests against
   a real PostgreSQL service. Do not ship an empty migration history or make
   the app select PostgreSQL before all repositories support it.

## Explicit non-claims

This catalog does not implement migrations, PostgreSQL repositories, data
transfer, distributed queue claiming or multi-host support. SQLite remains
the default and supported backend; PostgreSQL work is still in preparation.

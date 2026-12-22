# Multi-host persistence and audit execution

**Status:** Accepted architecture decision; implementation not yet complete.

## Decision

Use PostgreSQL as the shared system of record for hosted and multi-host deployments. Keep SQLite as the zero-configuration local/self-hosted mode, with an explicit single-node limitation.

Use PostgreSQL itself for distributed audit-job claiming and lease ownership. Workers claim jobs in short transactions with `SELECT ... FOR UPDATE SKIP LOCKED`, then commit before crawling. Do not make Redis the authoritative job queue. Redis remains an optional shared rate-limit backend and may be used for non-authoritative caching, but a Redis outage must not silently lose accepted audit jobs.

## Why PostgreSQL owns the queue

The audit row, queue row, progress snapshot, progress events, tenant budgets, idempotency record and final report need transactional consistency. A separate Redis queue would require an outbox/inbox protocol to avoid committing an audit in SQL while losing its queue message (or publishing a message for a rolled back audit). PostgreSQL can atomically persist the audit and queue entry, and claim work across API/worker hosts without a second source of truth.

## Required job ownership model

Each queue row will include a monotonically increasing `lease_generation` (or equivalent fencing token), a worker identity, lease expiry, attempt count, and cancellation state.

1. An API transaction inserts the audit, queue row and idempotency mapping.
2. A worker claims the oldest eligible job with `FOR UPDATE SKIP LOCKED`, increments `lease_generation`, assigns its worker ID and expiry, and commits.
3. Heartbeats and every progress/finalization write compare both worker ID and generation, and require a live lease. An old worker can never write after a later claim, even if worker IDs are reused.
4. Expired jobs are eligible for bounded retry; cancellation and maximum-attempt failure are resolved transactionally.
5. Audit status, progress snapshot/event and queue state are updated in the same database transaction wherever they represent one state transition.

Lease timestamps use database time (for example `CURRENT_TIMESTAMP`) for claiming and comparisons, avoiding disagreements between host clocks.

## Migration sequence

### 1. Storage boundary

- Inventory every direct SQLite connection and SQL dialect assumption across API, worker, tenancy, authentication, integrations, retention and backup code.
- Introduce repository/session boundaries around business operations without changing existing SQLite behavior.
- **Implemented safety gate:** `RANKBRIDGE_DATABASE_BACKEND` now explicitly accepts `sqlite` and refuses `postgres` at API/worker startup until runtime repositories are converted. Unknown values fail closed. The default remains `sqlite` for backward compatibility.
- Remaining: introduce repository/session boundaries and backend-specific implementations without silently falling back from PostgreSQL to local SQLite.

### 2. PostgreSQL schema and migrations

- Add versioned Alembic migrations for every persisted table, index, foreign key, uniqueness constraint and check constraint.
- Preserve tenant ownership and foreign-key cascade semantics.
- Replace SQLite-only introspection and migration code with versioned migrations.
- Add a tested, operator-invoked SQLite-to-PostgreSQL migration command with preflight checks, backup, row-count/checksum verification and a no-delete rollback path. Do not dual-write production data.

### 3. Distributed queue

- Implement PostgreSQL job claiming with `SKIP LOCKED`, DB-time leases and monotonically increasing fencing tokens.
- Make idempotency, quota reservation, job insertion and state transitions transactional.
- Add multi-process and multi-host concurrency tests: only one worker claims a lease generation; stale generations cannot heartbeat, write progress, acknowledge cancellation or finalize a report.
- Test worker crash, lease expiry, retry limits, cancellation races and database failover/reconnect behavior.

### 4. Operations and release gates

- Add a private PostgreSQL service to development Compose; do not publish its port by default. Production deployments must use managed/private networking, encrypted connections, backups and tested restore procedures.
- Run integration tests against a real PostgreSQL service in CI, in addition to the existing SQLite suite.
- Document connection pooling, migration rollout, backup/restore, monitoring, retention, and failure recovery.
- Keep SQLite supported for local development and clearly document that it is not a horizontally shared database.

## Non-goals

- Redis Streams or Redis locks as a second authoritative job store.
- Claiming multi-host readiness while any tenant, audit, integration, progress or credential data still lives only in a host-local SQLite file.
- Automatic production data migration or destructive schema conversion.


## PostgreSQL schema migration coverage

Alembic revisions now cover the full 31-table application schema catalog:

- `0001_core_tenancy.py`: organizations, users, projects, audits, memberships, tenant API keys, tenant audit events, API rate limits and organization invitations.
- `0002_application_schema.py`: audit queue, idempotency, progress snapshots/events, domain verification, OIDC transactions and browser sessions, Google Search Console and Bing OAuth/connections/schedules/history, WordPress connections/post locks/drafts/executions, fix decisions, AI analyses and visibility imports.

The PostgreSQL queue schema includes a fencing token required by the tested multi-worker queue primitives. PostgreSQL uses native timestamp, boolean, date and binary column types where appropriate. The migration integration test verifies the complete expected table set, foreign-key presence, upgrade and downgrade against an isolated PostgreSQL schema.

**Important boundary:** schema coverage is not runtime backend support. The API, worker and integration repositories still use SQLite-specific SQL and connection handling. No SQLite-to-PostgreSQL data importer or automatic backend switch is included. Keep SQLite as the active backend until repository conversion, data migration tooling and end-to-end PostgreSQL runtime tests are complete.

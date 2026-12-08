# RankBridge AI — Product Roadmap

This roadmap distinguishes shipped capabilities from planned work. A feature is
not considered complete until implementation, tests, security review and
operational documentation are in place.

## Product direction

RankBridge is an optimization workflow platform with three connected products:

1. **Open-source engine and SDK** — local, transparent, bounded website audits.
2. **RankBridge Cloud** — secure multi-user workspace for projects, audits,
   visibility history, collaboration and subscriptions.
3. **AI and automation layer** — evidence-grounded analysis, MCP tools and
   approval-controlled CMS changes.

The product must never promise rankings, indexing, traffic growth or AI citations.
Heuristic audit scores and observed search-performance metrics remain separate.

## Phase 0 — Existing foundation (implemented MVP)

- Python crawler, sitemap/robots diagnostics and deterministic SEO/AEO checks.
- JSON/HTML reports and vetted preview-only remediation proposals.
- Self-hosted FastAPI + SQLite dashboard and durable single-node audit worker queue.
- Optional MCP server and manual Search Console CSV import.
- Non-root Docker image, Docker Compose, persistent SQLite volume and health check.

Limitations: self-hosted single-node operation with a durable SQLite worker
queue but no horizontal worker scaling, no domain ownership verification and
no production-hosted SaaS operations.

## Phase 1 — AI analysis foundation (implemented foundation)

- Optional OpenAI-compatible provider adapter; no provider key required for core audits.
- Strict structured response schema and bounded evidence context.
- Every AI insight must reference finding codes already present in the audit.
- Clear uncertainty/limitations; no claims of ranking or AI-citation probability.
- CLI, MCP and tenant-scoped API/dashboard analysis of completed audits.
- Optional WordPress title/excerpt drafting from bounded page text and matching
  audit findings; drafts remain in RankBridge until explicitly reviewed.
- Provider selection via environment variables; never store AI API keys in reports.

Acceptance: tests cover missing configuration, malformed responses, invented
finding references, endpoint transport policy and evidence limits.

## Phase 2 — Real search visibility integrations

- [x] Import Search Console query/page CSV exports through tenant-authenticated API routes.
- [x] Persist imported visibility snapshots per organization and expose paginated list/detail reads.
- [x] Google Search Console OAuth connection with read-only scope, PKCE, one-time state, encrypted refresh-token storage and tenant-scoped property listing.
- [x] User-triggered query/page Search Analytics sync with owner-level property enforcement and tenant-scoped history.
- [x] On-demand period-over-period comparison for clicks, impressions, CTR and average position.
- [x] Conservative, threshold-based review signals for significant Search Console changes.
- [x] User-controlled refresh and provider-side refresh-token revocation.
- [x] Tenant-scoped scheduled Search Console refresh with pause/resume/delete, owner revalidation and bounded worker processing.
- [x] Read-only Bing Webmaster OAuth integration for registered sites and daily clicks/impressions, including tenant-scoped scheduled refresh; query/page-level analytics remain planned.

Observed Search Console metrics remain separate from crawler-derived heuristic
scores. Review signals are threshold-based prompts, not proof of causes.

Acceptance: verified property ownership, tenant-scoped credentials, token
encryption, consent, rate limits and integration tests using mocked providers.

## Phase 3 — SaaS identity and tenant security (foundation implemented)

- [x] Organizations, external-identity users, memberships, scoped API keys and tenant activity events.
- [x] Trusted local tenant provisioning and tenant-safe browser dashboard.
- [x] Random per-tenant API key issuance, SHA-256 hash-at-rest, scope validation,
  expiry checks, last-used tracking and organization-bound revocation.
- [x] Project organization ownership and tenant scoping on project, audit,
  history, visibility and integration resources.
- [x] Per-key read/write scopes and cross-tenant resource concealment as 404.
- [x] Provider-neutral RS256 OIDC ID-token verification.
- [x] OIDC authorization-code flow with PKCE, one-time state/nonce storage,
  secure browser sessions, CSRF defenses and logout.
- [x] Add an explicit hosted mode that disables the all-tenant operator key while preserving tenant API-key and OIDC session authentication; operator-only maintenance routes are unavailable in this mode.
- [x] Secure tenant invitations and team management: expiring single-use tokens bound to verified account email, owner/admin role boundaries, CSRF-protected browser-session routes, tenant isolation and last-owner protection. Invitation delivery is currently manual; provider-backed email and delivery monitoring remain planned. Resend rotates the one-time token without extending its original expiry.
- [x] Exact-host project ownership verification via one-time HTTPS well-known file challenge.
- [x] DNS TXT verification as an alternative method.
- [x] Single-node SQLite online backup, integrity check and guarded restore CLI.
- [x] Add persistent organization/operator API request limits and a separate hourly audit-submission throttle with 429/Retry-After responses.
- [x] Add independent per-organization hourly limits for manual Google Search Console and Bing Webmaster syncs and Search Console period comparisons; reject excess requests before provider token refresh or outbound calls.
- [ ] Expand quotas and abuse controls, scheduled offsite backups, deletion/export workflows and hosted disaster recovery.

**Security boundary:** the operator key remains a privileged all-tenant
credential in the backward-compatible self-hosted default. Hosted deployments
can disable it with `RANKBRIDGE_OPERATOR_KEY_ENABLED=false`; this also disables
operator-only maintenance routes, while tenant API keys and OIDC sessions
remain available. The initial browser OIDC flow is self-hosted; hosted SaaS
hardening, invitations, domain verification and independent security review
remain required before public SaaS exposure.

## Phase 4 — Durable cloud execution

- [x] SQLite-backed durable audit queue with persisted crawl options, separate worker service, leases, crash recovery and up to three attempts.
- [x] Fence expired worker leases: heartbeats cannot resurrect an expired lease, and stale workers cannot persist progress or finalize jobs.
- [x] Per-tenant active queue limits, concurrent worker caps and rolling 30-day requested crawl-page budgets.
- [ ] PostgreSQL shared persistence and transactional `SKIP LOCKED` audit queue with DB-time leases and monotonic fencing tokens; SQLite remains the local single-node mode.
- [x] Inventory SQLite connection, schema, query, transaction and queue dependencies before extracting backend-aware repositories; see `docs/architecture/sqlite-persistence-inventory.md` and the table-owner catalog in `docs/architecture/persistence-schema-catalog.md`.
- [x] Centralize SQLite schema initialization and remove shadowed API schema/connection helpers; cover fresh/idempotent initialization, legacy upgrades, required indexes and foreign-key integrity.
- [x] Add a read-only, deterministic SQLite schema snapshot exporter covering table/column metadata, constraints, indexes, views, triggers and integrity diagnostics; document its use in migration preparation.
- [x] Add deterministic schema snapshot comparison for tables, columns, indexes, foreign keys, views and triggers; cover exporter/comparator CLI integration against temporary initialized SQLite databases.
- [x] Optional `Idempotency-Key` support for audit submissions: retries with the same tenant-scoped key and identical payload return the original audit; reusing a key with a different request returns 409.
- [x] Tenant-scoped job cancellation for queued and running audits, including dashboard control and activity logging.
- [x] Durable latest-state audit progress snapshots, tenant-scoped polling API and dashboard updates; last known counters survive expired-lease recovery.
- [x] Configurable audit and tenant activity retention with bounded daily pruning; active jobs and audits tied to WordPress review history are protected.
- [x] Live audit progress event streaming with tenant-scoped authenticated SSE and resumable event IDs.
- [x] Route crawler robots, sitemap and page requests through an operator-controlled egress proxy; fail closed when the proxy is required but missing.
- [x] Add a Compose-managed Squid proxy with non-public destination ACLs, restricted web ports, an unpublished listener and a CI check proving private-service access is denied through the proxy.
- [x] Isolate the Compose worker on an internal-only network with no default route; the Squid sidecar relays DNS and is the only service with outbound network access. CI verifies DNS resolution, blocked direct worker egress, successful proxied public HTTPS and private-destination denial.
- [x] Isolate the Compose API and worker on an internal-only network; API HTTPX/urllib traffic, worker crawler traffic and scheduled Search Console/Bing syncs use Squid. Add a loopback-published Nginx ingress gateway on a no-masquerade bridge. CI verifies app direct egress is blocked, public HTTPS works through the proxy, and the gateway remains reachable without direct public egress.
- [x] Add startup validation requiring matching HTTPX/urllib proxy variables when `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true`; API and worker fail closed if any proxy variable is missing or mismatched.
- [x] Validate configured AI and OIDC endpoint authorities: reject malformed URLs, credentials, fragments, loopback/private literal addresses and insecure schemes; allow plain-HTTP AI endpoints only for exact loopback hosts in local development.
- [x] Split Squid into a public-web crawler listener and a provider-only API listener; enforce built-in Google/Bing/Microsoft/OpenAI/Anthropic/Azure OpenAI/WordPress.com domains plus validated operator-configured hostnames. CI verifies allowed provider/custom domains and denies unrelated public domains from both API and worker.
- [ ] Add dynamic per-workspace provider allowlists for hosted multi-tenant deployments and apply equivalent network policy to Kubernetes/other orchestration.
- [x] Add an optional Redis-backed atomic fixed-window limiter for shared API/audit quotas across API processes; Compose runs a private persistent Redis service, while local development retains SQLite.
- [x] Add CI coverage for loopback, link-local metadata, private/shared/reserved/documentation/multicast IPv4, loopback/link-local/private/documentation/multicast IPv6, and a synthetic hostname resolving to a private IP; run the matrix from both API and worker through Squid.
- [ ] Validate time-varying DNS rebinding, IPv4/IPv6 and cloud-metadata protections in the production environment.
- Observability, alerting, scheduled offsite backups and disaster recovery.

## Phase 5 — Approval-controlled automation (restricted WordPress writes implemented)

- [x] Vetted remediation proposals from deterministic audit findings.
- [x] Tenant-scoped approve/reject/pending decisions with activity logging.
- [x] Encrypted WordPress Application Password connection; read-only by default.
- [x] Published WordPress post/page inventory and evidence-grounded AI title/excerpt drafts.
- [x] Explicit write-mode opt-in using a restricted custom role; administrator,
  publishing, other-user editing, deletion, page editing and site-admin
  capabilities are rejected.
- [x] Per-draft approval plus separate per-action confirmation before applying
  title/excerpt updates to published posts authored by the connected user.
- [x] Before/after snapshots, post-update verification and guarded rollback.
- [x] Side-by-side before/after review for WordPress title and excerpt drafts.
- [x] Require an explicit exact-host allowlist for WordPress write mode, apply and rollback (staging-first guardrail).
- [x] Require verified ownership of the project's exact WordPress hostname before applying approved content updates.
- [x] Snapshot and revalidate WordPress post title/excerpt before apply and rollback; reject stale content.
- [ ] Broader CMS adapters.
- [ ] Support for pages and SEO-plugin metadata with scoped permissions.
- [ ] High-risk canonical, robots, redirects, deletion and bulk content changes
  require elevated confirmation.
- [x] Per-post RankBridge write locks, lease recovery and explicit manual reconciliation for uncertain WordPress outcomes; external editor races remain a documented residual limitation.

**Write boundary:** RankBridge currently changes only the WordPress post title
and excerpt. It does not modify body content, pages, publishing status, SEO
plugin metadata, redirects, robots or canonical settings. WordPress does not
provide atomic compare-and-swap for these fields, so concurrent edits during
the final read/write window remain a residual race. Use a dedicated custom role,
HTTPS and backups.

Acceptance: no mutation without explicit approval; every applied change has an
actor, target, before/after snapshot, timestamp, result and guarded rollback.

## Phase 6 — Commercial launch

- Plans, metering, billing, support and transparent usage limits.
- Onboarding, domain verification, scheduled audits and team workspaces.
- Privacy policy, terms, data retention controls and security response process.
- Public status page, uptime monitoring and incident playbooks.
- Free/open-source tier remains useful without a paid provider key.

## Release gates

A phase is not production-ready solely because CI passes. Required gates include
security review, dependency updates, migration testing, tenant isolation tests,
operational runbooks and verified deployment configuration.


### Tenant activity audit log

The API records tenant-scoped project, audit, visibility, integration, AI
analysis and remediation/WordPress decision events and exposes
`GET /v1/events` to callers with `audits:read`. Events contain resource
identifiers and minimal metadata only; API secrets are never recorded.
Operator-key activity is intentionally not attributed to a tenant because the
operator key is global.

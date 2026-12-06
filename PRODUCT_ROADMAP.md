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
- JSON/HTML reports and preview-only remediation plans.
- Self-hosted FastAPI + SQLite dashboard and process-local jobs.
- Optional MCP server and manual Search Console CSV import.

Limitations: self-hosted single-node Docker deployment, no durable workers,
no domain ownership verification, no CMS writes and no production-hosted SaaS operations.

## Phase 1 — AI analysis foundation (implemented foundation)

- Optional OpenAI-compatible provider adapter; no provider key required for core audits.
- Strict structured response schema and bounded evidence context.
- Every AI insight must reference finding codes already present in the audit.
- Clear uncertainty/limitations; no claims of ranking or AI-citation probability.
- CLI, MCP and tenant-scoped API/dashboard analysis of completed audits.
- Provider selection via environment variables; never store API keys in reports.

Acceptance: tests cover missing configuration, malformed responses, invented
finding references, endpoint transport policy and evidence limits.

## Phase 2 — Real search visibility integrations

- [x] Import Search Console query/page CSV exports through tenant-authenticated API routes.
- [x] Persist imported visibility snapshots per organization and expose paginated list/detail reads.
- [x] Google Search Console OAuth connection with read-only scope, PKCE, one-time state, encrypted refresh-token storage and tenant-scoped property listing.
- [x] User-triggered query/page and date-dimension Search Analytics sync with owner-level property enforcement and tenant-scoped history.
- [x] On-demand period-over-period comparison for clicks, impressions, CTR and average position.
- [x] Conservative, threshold-based review signals for significant Search Console changes.
- [ ] Scheduled refresh.
- Bing Webmaster Tools integration where supported.
- [x] Persist query/page/date metrics with source, property, date range and import time.
- [x] Compare periods, detect meaningful changes and separate observed data from
  crawler-derived heuristics.
- [x] User-controlled Google connection/disconnect, encrypted credential storage and provider-side refresh-token revocation.
- [ ] User-controlled data refresh and scheduled refresh.

Acceptance: verified property ownership, tenant-scoped credentials, token
encryption, consent, rate limits and integration tests using mocked providers.

## Phase 3 — SaaS identity and tenant security (foundation started)

- [x] SQLite schema for organizations, external-identity users, memberships,
  scoped API keys and tenant audit events.
- [x] Organization owner membership bootstrap from a verified identity-provider
  subject (authentication itself is not implemented here).
- [x] Random per-tenant API key issuance, SHA-256 hash-at-rest, scope validation,
  expiry checks, last-used tracking and organization-bound revocation.
- [x] Additive project organization ownership column; existing legacy projects
  remain unassigned rather than being silently assigned to a tenant.
- [x] Integrate tenant-key authentication and enforce organization scoping on
  project creation/list/detail, audit submission, history and report retrieval.
- [x] Enforce per-key read/write scopes and conceal cross-tenant resources as 404.
- [x] Add trusted local tenant provisioning and a tenant-safe browser dashboard.
- [ ] Replace the privileged operator-key model for hosted deployments.
- [x] Add provider-neutral RS256 OIDC ID-token verification for configured issuer/audience/JWKS and nonce (verification primitive only).\n- [x] Implement initial OIDC authorization-code flow with PKCE, one-time state/nonce storage, secure browser sessions, CSRF defenses and logout.
- [ ] Invitations and team management.
- [ ] Domain verification via DNS TXT and/or controlled file token.
- [ ] Quotas, abuse controls, backups and deletion/export workflows.

**Security boundary:** tenant API-key access is now enforced on resource routes,
but the configured operator key remains a privileged all-tenant credential.
The initial self-hosted browser OIDC/session flow and tenant-safe dashboard are implemented, but hosted SaaS hardening, invitations and self-service organization controls remain incomplete.
Do not expose this as hosted SaaS before those gates, deployment hardening and
independent security review are complete.

Do not expose the current single-operator API as a public SaaS before this phase
is complete and independently security-reviewed.

## Phase 4 — Durable cloud execution

- Worker queue (Redis-backed or managed queue), retries and idempotency.
- Per-tenant concurrency and crawl budgets.
- Job cancellation, progress events and retention policies.
- Network-level egress restrictions to mitigate SSRF/DNS rebinding; no redirects,
  private/reserved IPs or cloud metadata access.
- Observability, alerting, backups and disaster recovery.

## Phase 5 — Approval-controlled automation (approval foundation implemented)

- [x] Vetted preview-only remediation proposals from audit findings.
- [x] Tenant-scoped approve/reject/pending decisions with activity logging.
- [x] Read-only WordPress Application Password connection with encrypted storage and published post/page listing.
- [x] AI-generated title/excerpt draft previews stored in RankBridge with human review decisions; no CMS writes.
- [ ] Side-by-side WordPress preview/diff and approved CMS write execution.
- [ ] CMS write adapters with scoped credentials and rollback.
- [ ] Explicit per-action approval, least-privilege credentials and scoped writes.
- High-risk canonical, robots, redirects, deletion and bulk content changes
  require elevated confirmation.
- Idempotency keys, pre-change snapshots, rollback and immutable action logs.
- Dry-run mode and staging-first validation.

Acceptance: no mutation without explicit approval; every applied change has
actor, target, before/after, timestamp, result and rollback reference.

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

The API records tenant-scoped `project.created` and `audit.queued` events and exposes `GET /v1/events` to callers with `audits:read`. Events contain resource identifiers and minimal metadata only; API secrets are never recorded. Operator-key activity is intentionally not attributed to a tenant because the operator key is global.

# RankBridge AI

**Practical SEO + Answer Engine Optimization (AEO) audits for the web.**

RankBridge AI is an open-source Python toolkit that crawls a website, identifies observable technical SEO and answer-readiness issues, prioritizes recommendations, and exports reports. It is designed as the foundation for a Python SDK, hosted platform, and MCP integration.

> RankBridge reports measurable site signals; it does not promise search rankings, indexing, or citations in AI answers.

## Quick start

Requires Python 3.11+.

```powershell
python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -e .
rankbridge audit https://example.com --max-pages 30
rankbridge fixes
```

The audit writes `rankbridge-report.json` and `rankbridge-report.html`. The fixes command reads the JSON audit and writes `rankbridge-fix-plan.json`. You can specify paths with `rankbridge fixes --input audit.json --output proposed-fixes.json`.

## Current checks

- Bounded same-host crawling from the start URL and discovered sitemap URLs
- Sitemap coverage counts: discovered, crawled, and not crawled (without guessing why)
- URLs this crawler skipped because of robots.txt
- Redirect responses and their Location headers (redirects are recorded, never followed)
- Explicit robots.txt retrieval status notes
- HTTP response status
- Missing or unusually long page titles
- Missing meta descriptions and canonical links
- Invalid, relative, cross-host, and multiple canonical declarations
- Sitemap-versus-canonical mismatches for manual review
- Duplicate titles and meta descriptions across crawled pages
- Missing H1 headings and basic heading structure
- Images with missing or empty alt attributes
- Internal links and main-content landmark presence
- Confirmed broken internal links when the destination was also fetched and returned HTTP 4xx/5xx (unfetched links are not guessed to be broken)
- Robots meta `noindex` directives
- HTTP `X-Robots-Tag: noindex` response headers
- All detected `robots` and `googlebot` meta declarations, rather than only the first tag
- Report section separating crawl permission, sitemap coverage, redirect observations, canonical signals, and noindex directives
- JSON-LD syntax parsing

## Fix recommendation engine

The preview-only planner maps known finding codes to narrowly scoped recommendations, labels each proposal with low/medium/high risk, and flags changes that require explicit approval. Unknown finding codes are left for manual review.

**No fixes are applied.** The planner does not edit HTML, files, server settings, or CMS content. Canonical and indexability changes are high risk and always require approval. The generated before/after fields describe the proposed direction, not an automatically generated patch.

AEO heuristics are advisory, not a measure of whether an AI system will cite a page.

## Safety

- Only absolute HTTP(S) URLs are accepted.
- Non-public IP resolutions and localhost are blocked before requests.
- Redirects are not followed.
- `robots.txt` is respected by default.
- Page count, crawl depth, timeout and response size are bounded.
- Downloaded JavaScript is never executed.
- The remediation planner is preview-only and never mutates the audited site.

**Deployment warning:** application-level DNS checks alone cannot fully prevent DNS rebinding. A production hosted crawler needs network-level egress filtering, domain ownership verification, tenant isolation, quotas, and security review. Only audit websites you own or are authorized to assess.

## Project status

RankBridge AI includes a Python CLI and SDK, bounded crawler, sitemap and robots diagnostics, deterministic technical SEO/AEO checks, JSON/HTML reports, preview-only remediation plans, JSON-LD structural analysis, an authenticated self-hosted FastAPI dashboard, organization-scoped API keys and activity history, durable SQLite-backed audit jobs with a dedicated worker, Google Search Console integration, and approval-controlled WordPress title/excerpt updates. It remains a self-hosted single-node product rather than production SaaS. JavaScript rendering, multi-host distributed workers, broader CMS adapters, billing and hosted SaaS operations remain planned.

## Development

```powershell
python -m pip install -e ".[dev]"
pytest
```

## License

MIT. See [LICENSE](LICENSE).

## Python SDK

Use RankBridge directly from Python without invoking the CLI:

```python
from rankbridge import AuditOptions, audit_site

report = audit_site(
    "https://example.com",
    options=AuditOptions(max_pages=50, max_depth=2),
)
print(f"Audit score: {report.score}/100")
for finding in report.findings:
    print(f"[{finding.severity}] {finding.title}: {finding.url}")
```

The SDK call is synchronous and read-only. It returns the same structured `AuditReport` model used by the CLI. Options enforce bounded crawl limits. Any hosted service wrapping the SDK must add authentication, quotas, tenant isolation, and network-level egress filtering; application DNS validation alone is not sufficient SSRF protection.

### Structured data and answer-readiness signals

The analyzer parses JSON-LD blocks, extracts declared `@type` values (including nodes in `@graph`), and flags parsed nodes that omit `@context` or `@type`. Non-Schema.org HTTP contexts are surfaced as a low-severity review signal, not treated as invalid JSON. These checks are deliberately conservative: RankBridge does not invent a schema type for a page or claim that structured data guarantees rich results or AI citations.

## Self-hosted HTTP API (MVP)

Install the API dependencies (included in the standard package), set a strong API key, then run:

```powershell
$env:RANKBRIDGE_API_KEY = "replace-with-a-random-secret-at-least-24-characters"
$env:RANKBRIDGE_DATABASE_PATH = "D:\\rankbridge-data\\rankbridge.sqlite3"
uvicorn rankbridge.api:app --host 127.0.0.1 --port 8000
```

### One-command Windows startup

After installing the project with `python -m pip install -e .`, run this from the repository root in PowerShell:

```powershell
.\\scripts\\start-rankbridge.ps1
```

The script generates a temporary API key if one is not already set, stores the SQLite database under your Windows Local AppData folder, and binds the server to localhost only. Copy the displayed key into the dashboard. The key is regenerated on a new PowerShell session unless you set your own `RANKBRIDGE_API_KEY`.

### Browser dashboard

Open `http://127.0.0.1:8000/dashboard` after starting the API. Enter the configured API key to connect, create projects, start audits, and inspect report history. The key is held in page memory only and is not written to local storage. The dashboard is intentionally served by the same-origin API and does not require a separate Node.js build.

The API provides:
- `GET /health` — public health check
- `GET /v1/events` — tenant-scoped activity history (requires `audits:read`)
- `POST /v1/projects` and `GET /v1/projects` — create/list projects
- `POST /v1/projects/{project_id}/domain-verifications` — issue a one-time HTTPS file challenge
- `GET /v1/projects/{project_id}/domain-verifications` — inspect verification status
- `POST /v1/projects/{project_id}/domain-verifications/{verification_id}/verify` — verify the challenge file
- `POST /v1/projects/{project_id}/audits` — queue a bounded read-only audit
- `GET /v1/audits/{audit_id}` — inspect job status and completed report
- `GET /v1/audits/{audit_id}/progress` — read the latest durable crawl stage and page counters
- `GET /v1/audits/{audit_id}/progress/stream` — receive persisted progress updates as authenticated server-sent events

Send `Authorization: Bearer $RANKBRIDGE_API_KEY` with every `/v1` request. The server refuses to start without a configured key of at least 24 characters. SQLite persists project and audit history.

**Tenant API-key access:** the API also accepts the per-organization keys created by the tenant-key management primitives. Tenant keys are checked for expiry/revocation and their scopes are enforced; project creation, listing, detail, audit submission, history and report retrieval are organization-scoped. A tenant cannot distinguish another organization's resource from a missing resource (404). The configured `RANKBRIDGE_API_KEY` remains a privileged operator key that can access all organizations for local administration and backward compatibility. Keep it secret and never give it to a tenant.

Audit jobs and their latest progress snapshots are persisted in SQLite. Run the dedicated worker process alongside the API; expired leases are recovered after a worker restart, and crawl counters are retained while the job resumes. The dashboard consumes the authenticated progress event stream and displays real stage/page counts without inventing a percentage. Clients can reconnect with the `after_id` query parameter to resume from a previously received event ID. This is still a single-node SQLite queue, not a horizontally scalable multi-host worker system.

Tenant provisioning is available only through a trusted local operator shell. After verifying a user through your identity provider outside RankBridge, provision the organization and one-time API key with `rankbridge tenant-create --name "Acme" --identity-provider "https://issuer.example/" --external-subject "verified-subject"`. The command does not perform or verify login; never pass an unverified subject. It prints the raw API key once. Revoke it with `rankbridge tenant-key-revoke --organization-id ORG_ID --key-id KEY_ID`. Set `RANKBRIDGE_DATABASE_PATH` or pass `--database` so the CLI and API use the same database. Browser OIDC authorization-code login and opaque sessions are implemented as an opt-in self-hosted feature. Configure all OIDC values below before enabling it. Invitations, team management, password login and self-service organization creation are not implemented. The durable SQLite queue supports a dedicated worker and lease recovery, but remains single-node and does not provide distributed multi-host execution. This is **not production-ready hosted SaaS**. Before public deployment add verified identity onboarding, domain ownership checks, multi-host queue coordination, HTTPS, secret rotation, scheduled offsite backups, operational monitoring and an independent security review. The current SQLite deployment includes organization-scoped API rate limits and audit-submission throttles, but a multi-host deployment needs a shared Redis-backed limiter. Bind to localhost for local use.

### Export and compare SQLite schema metadata

Export the database structure before planning migrations. The exporter opens an
existing database in read-only mode and emits schema metadata only:

```powershell
python scripts/export_sqlite_schema.py .\\data\\rankbridge.sqlite3 > .\\schema-before.json
python scripts/export_sqlite_schema.py .\\data\\rankbridge.sqlite3 > .\\schema-after.json
python scripts/compare_sqlite_schema.py .\\schema-before.json .\\schema-after.json
```

The snapshot includes table definitions, columns, foreign keys, indexes,
views, triggers and integrity results; it does not include application rows.
The comparison reports added, removed and changed schema objects as
deterministic JSON. It reads the two snapshot files and never connects to or
modifies either database. Treat snapshots as operational metadata and review
destructive changes manually. See
[the persistence schema catalog](docs/architecture/persistence-schema-catalog.md)
for migration-preparation guidance.

### SQLite backup, restore and integrity checks

RankBridge includes database maintenance commands for the self-hosted SQLite deployment:

```powershell
# Check the configured database
rankbridge db-check

# Create a consistent online backup (committed WAL data is included)
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
rankbridge db-backup --output ".\\backups\\rankbridge-$stamp.sqlite3"

# Restore a verified backup to a separate database
rankbridge db-restore ".\\backups\\rankbridge-$stamp.sqlite3" --database ".\\rankbridge-restored.sqlite3"
```

The source database defaults to `RANKBRIDGE_DATABASE_PATH` or `rankbridge.sqlite3`. Backups are created with SQLite's online backup API, integrity-checked before publication, written through an atomic temporary file, and restricted to owner-only permissions where supported. Existing backup files are not replaced unless `--overwrite` is supplied.

For Docker Compose, a backup can be created while the API and worker are running:

```powershell
docker compose exec rankbridge rankbridge db-backup --database /data/rankbridge.sqlite3 --output /data/backups/rankbridge.sqlite3
docker compose exec rankbridge rankbridge db-check --database /data/rankbridge.sqlite3
```

Before restoring the live database, stop the API and worker. Then restore with explicit overwrite confirmation and restart them:

```powershell
docker compose stop rankbridge rankbridge-worker
docker compose run --rm --no-deps rankbridge rankbridge db-restore /data/backups/rankbridge.sqlite3 --database /data/rankbridge.sqlite3 --overwrite
docker compose up -d rankbridge rankbridge-worker
```

Backups contain tenant data and encrypted integration credentials. Protect them like production data: encrypt at rest and in transit, restrict access, copy them off the host, define retention, and periodically test restores. These commands provide single-node SQLite backup/restore primitives; they do not provide scheduled offsite backups or a complete disaster-recovery service.

### Optional OIDC browser login

The self-hosted API includes an opt-in OIDC authorization-code flow with PKCE S256, one-time state and nonce, issuer/audience/JWKS ID-token verification, organization provisioning for first-time identities, hashed opaque sessions, HttpOnly session cookies, CSRF-protected logout, and session revocation.

Configure these environment variables from your identity provider's trusted application settings (never from user input):

```powershell
$env:RANKBRIDGE_OIDC_ISSUER = "https://accounts.example.com/"
$env:RANKBRIDGE_OIDC_AUDIENCE = "your-client-id"
$env:RANKBRIDGE_OIDC_JWKS_URI = "https://accounts.example.com/.well-known/jwks.json"
$env:RANKBRIDGE_OIDC_AUTHORIZATION_ENDPOINT = "https://accounts.example.com/authorize"
$env:RANKBRIDGE_OIDC_TOKEN_ENDPOINT = "https://accounts.example.com/token"
$env:RANKBRIDGE_OIDC_CLIENT_ID = "your-client-id"
$env:RANKBRIDGE_OIDC_CLIENT_SECRET = "your-client-secret"
$env:RANKBRIDGE_OIDC_REDIRECT_URI = "https://your-domain.example/auth/callback"
```

Start login at `/auth/login`. The provider returns to `/auth/callback`; `GET /auth/me` returns the current session and CSRF token; `POST /auth/logout` requires that token in `X-CSRF-Token`. Set `RANKBRIDGE_COOKIE_SECURE=false` only for isolated local HTTP development; keep it enabled behind HTTPS. The callback uses a fixed configured redirect URI and does not accept arbitrary post-login redirect targets.

This is an initial single-organization-per-user browser login, not a complete commercial identity platform. It does not yet include invitations, account linking, password reset, multi-organization switching, provider discovery, rate limiting, or a polished login UI. Use a trusted OIDC provider and HTTPS, protect the client secret, configure secure reverse-proxy headers, and complete an independent security review before exposing it publicly.

## MCP server (optional)

RankBridge provides an optional Model Context Protocol server for compatible AI clients. Install the extra and start the stdio server:

```powershell
python -m pip install -e ".[mcp]"
rankbridge-mcp
```

Tools exposed:
- `audit_website` — run a bounded, read-only audit of an authorized public website.
- `preview_fix_plan` — convert an audit JSON report into a human-reviewable remediation plan.

The MCP server does not execute fixes or modify websites. Configure the client to launch `rankbridge-mcp` as a local stdio process. The MCP dependency is optional and is not installed by the standard package.

## Import real Search Console performance data

RankBridge can summarize a CSV export from the Google Search Console Performance report. Export a **Queries** or **Pages** table, then run:

```powershell
rankbridge visibility .\\gsc-queries.csv --output .\\visibility.json
```

The importer reports clicks, impressions, CTR, and impression-weighted average position, plus the top 20 queries or pages. It rejects malformed rows and records warnings. These are imported Search Console observations and are kept separate from RankBridge's heuristic audit score. The optional Google OAuth integration and scheduled Search Console refresh workflow are documented below; Bing API integration remains planned.

## Optional AI analysis

The core crawler and deterministic checks work without an AI provider. To generate an evidence-grounded advisory analysis, configure an OpenAI-compatible endpoint:

```powershell
$env:RANKBRIDGE_AI_API_KEY = "your-provider-api-key"
$env:RANKBRIDGE_AI_MODEL = "your-model-name"
# Optional for compatible providers:
$env:RANKBRIDGE_AI_ENDPOINT = "https://api.openai.com/v1/chat/completions"
rankbridge analyze-ai --input rankbridge-report.json --output rankbridge-ai-analysis.json
```

The AI layer receives a bounded set of existing audit findings, must cite known finding codes, and cannot execute fixes. Provider credentials are read from the environment and are not included in reports. Use a provider you trust before sending website audit details to it. HTTPS is required except for localhost development endpoints. This optional integration is not required for local audits and does not promise rankings or AI citations.

See [PRODUCT_ROADMAP.md](PRODUCT_ROADMAP.md) for the full AI, SaaS, search visibility and approval-controlled automation roadmap.

## OIDC identity verification foundation (optional)

Install the authentication extra with `python -m pip install -e ".[auth]"`. The provider-neutral `rankbridge.oidc.verify_id_token` helper validates RS256 ID tokens using a configured issuer, audience and trusted JWKS URL. It checks signature, issuer, audience, expiry, issued-at time, subject, nonce, and the authorized-party claim when multiple audiences are present. Tokens and login nonces are size/strength bounded; the helper returns email verification as an explicit boolean rather than assuming an email address is verified.

This is **not a complete login system**. It does not implement authorization redirects, code exchange, state/nonce persistence, browser sessions, CSRF protection, logout, invitations or user provisioning. A production integration must use a vetted OIDC authorization-code flow with PKCE, one-time state and nonce, secure HttpOnly/SameSite cookies, session rotation, CSRF defenses, issuer allowlisting and deployment-level HTTPS. The JWKS URL must be trusted operator configuration and must never be taken from an unverified token.

## Search visibility imports (API)

The API and dashboard can import a Google Search Console performance CSV export into the authenticated workspace. In the dashboard, use the **Search visibility** panel to select a CSV file (up to 1 MB) and review saved snapshots. The API endpoints are:

- `POST /v1/visibility/import` with JSON fields `csv_text` and optional `source_name` (maximum CSV payload: 1 MB).
- `GET /v1/visibility` lists saved imports with pagination.
- `GET /v1/visibility/{import_id}` retrieves one saved snapshot.

Imports are stored with their organization ID and are isolated between tenants. The API validates and aggregates observed clicks, impressions, CTR and impression-weighted average position. Manual CSV import is available alongside an optional Google OAuth connection. The connection uses the Search Console read-only scope, PKCE and encrypted refresh-token storage. The current OAuth milestone lists accessible properties; automatic query/page/date synchronization is the next integration step. Imported Search Console metrics remain separate from RankBridge's heuristic audit score.

## Google Search Console connection (optional, self-hosted)

Install the authentication extra:

```powershell
python -m pip install -e ".[auth]"
```

Create an OAuth 2.0 Web application in Google Cloud, enable the Search Console API, and register the exact HTTPS callback URI in your provider settings. Store credentials only in environment variables or a secret manager; never commit them.

## Search visibility integrations

The Google Search Console and Bing Webmaster integrations are read-only. They retrieve verified account properties and performance observations; they do not change provider settings or website content.

## Durable audit worker

The API persists queued audits in SQLite and a dedicated worker claims and executes them. SQLite write transactions prevent two workers from claiming the same job. Worker leases allow an expired job to be recovered after a process crash; failed attempts are retried up to three times before the audit is marked failed.

Docker Compose starts both `rankbridge` and `rankbridge-worker` against the same persistent volume. For local development, start `rankbridge-api` first, then run `rankbridge-worker` in a second terminal (both inherit the same `RANKBRIDGE_DATABASE_PATH`). This is a single-node SQLite queue, not a horizontally scalable multi-host queue; use a managed queue/database architecture before running multiple worker hosts.

## Bing Webmaster Tools (read-only)

Bing Webmaster can be connected with OAuth using the `Webmaster.read` scope. Register an OAuth client in Bing Webmaster Tools and configure `RANKBRIDGE_BING_CLIENT_ID`, `RANKBRIDGE_BING_CLIENT_SECRET` and the exact HTTPS callback URI in `RANKBRIDGE_BING_REDIRECT_URI`. The shared `RANKBRIDGE_TOKEN_ENCRYPTION_KEY` encrypts the refresh token at rest.

The dashboard lists sites available to the connected Bing account and can manually sync daily clicks and impressions for a selected site. The report derives CTR from those totals; it does not claim average position or keyword rankings. The sync window defaults to the last 28 complete days ending three days before the run date. Snapshots are tenant-scoped and appear in history. Automatic refresh can be configured from 6 hours to 7 days with a 7–90 day lookback; the dedicated worker checks due schedules on its polling loop and processes one per pass; long-running audits may delay a scheduled sync. Workspaces can have five active schedules by default, configurable with `RANKBRIDGE_TENANT_MAX_BING_SCHEDULES`. Disconnecting Bing pauses its schedules. This integration is read-only: it does not submit URLs, change site settings or modify website content. Disconnect removes the local token; revoke the application separately from Bing account settings if required.

The implementation uses Bing's JSON/HTTP API with OAuth bearer tokens, not the legacy SOAP or POX protocols. Query/page-level analytics remain future work.

## Project domain ownership verification

Project owners can verify the exact project hostname using either an HTTPS file challenge or a DNS TXT challenge. HTTPS file verification uses a path under `/.well-known/rankbridge-verification/`; DNS verification uses the TXT record name `_rankbridge-verification.<hostname>`. Publish the one-time token as the exact file contents or TXT value, then call the verify endpoint. Challenges expire after 24 hours, and creating a new challenge invalidates older pending challenges. Tokens are stored only as SHA-256 hashes and are returned only when first created. HTTPS requests do not follow redirects, require a public HTTPS host and limit the response body to 512 bytes. DNS verification may require time for propagation. Both methods prove control of that hostname at verification time; they do not prove search-engine ownership or guarantee future control.

## Scheduled Google Search Console refresh

When Google Search Console is connected, a browser user can create an automatic refresh schedule from the dashboard. Choose an owner-level property, query or page dimension, a 7–90 day lookback window, and a frequency from 6 hours to 7 days. The worker checks due schedules on its polling loop and processes one per pass; long-running audits may delay a scheduled sync. Each workspace can have five active schedules by default; operators can change this cap with `RANKBRIDGE_TENANT_MAX_GSC_SCHEDULES`. Each snapshot uses final Search Analytics data ending three days before the run date to avoid relying on the freshest provisional days.

Schedules are tenant-scoped, can be paused, resumed or deleted, and are automatically paused when the Google connection is disconnected. The worker rechecks owner-level property access on every run; failed runs store a safe error message and retry after an hour. The dedicated worker must be running for scheduled refreshes to execute. The integration requests the read-only Search Console scope and consumes Google's API quota.

## Historical data retention

The dedicated worker can prune old audit history and tenant activity events. Automatic pruning is **disabled by default**; set these operator-controlled environment variables to opt in:

- `RANKBRIDGE_AUDIT_RETENTION_DAYS`: age threshold for completed/failed audits (for example, `90`). A value of `0` disables audit pruning.
- `RANKBRIDGE_ACTIVITY_RETENTION_DAYS`: age threshold for tenant activity events (for example, `365`). A value of `0` disables event pruning.
- `RANKBRIDGE_RETENTION_BATCH_SIZE`: maximum rows per table per daily cleanup pass (default `500`, maximum `5000`).

Only terminal audits are eligible. Queued/running audits, projects, and audits referenced by WordPress drafts are retained; keeping those audits also preserves the review context for CMS updates and rollback records. Deleting an eligible audit cascades to its queue/progress snapshot, AI analysis and fix decisions. Activity events are pruned independently. Cleanup runs about once per day when the dedicated worker is running. Back up the SQLite volume before enabling automatic deletion; retention is an irreversible storage policy, not an archive.

## Tenant audit limits

The self-hosted API applies independent safety limits:

- `RANKBRIDGE_GLOBAL_MAX_ACTIVE_AUDITS` caps queued/running audits across the whole instance (default 20).
- `RANKBRIDGE_TENANT_MAX_ACTIVE_AUDITS` caps queued/running audits in one workspace (default 3).
- `RANKBRIDGE_TENANT_MAX_CONCURRENT_AUDITS` limits simultaneously running audits per workspace (default 1); the worker skips a busy workspace and can continue with another tenant's queued work.
- `RANKBRIDGE_TENANT_MONTHLY_PAGE_BUDGET` caps requested crawl pages over a rolling 30-day window per workspace (default 1,000). It sums each audit's requested `max_pages`, not actual pages crawled. Set it to `0` to disable this quota.

These are conservative self-hosted guardrails, not billing metering. The global cap protects the host; tenant caps prevent one workspace from monopolizing queue capacity.

## Audit cancellation

Workspace members with `audits:write` can cancel queued or running audits from project audit history or via `POST /v1/audits/{audit_id}/cancel`. Queued jobs are removed immediately. Running crawls move to `cancelling` and are marked `cancelled` when the worker reaches its completion/error boundary; the current crawler is not forcibly interrupted mid-request. Cancellation is tenant-scoped and recorded in the activity log.

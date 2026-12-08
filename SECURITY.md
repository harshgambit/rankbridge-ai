# Security policy

Report vulnerabilities privately using GitHub's repository vulnerability reporting feature rather than a public issue.

The crawler blocks non-public IP resolutions, disables redirects, bounds response size and crawl depth, respects robots.txt, and never executes downloaded scripts. In deployments that require proxy enforcement, set `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true` and configure `RANKBRIDGE_EGRESS_PROXY`. When the proxy is required but missing, crawler requests fail closed. Local development remains direct by default.

The Docker Compose deployment includes a Squid sidecar under `deploy/egress-proxy`. Both the API and worker are attached only to an `internal: true` network with no default route. API and worker HTTPX/urllib requests use matching `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy` and `https_proxy` settings. The worker uses these for scheduled Google Search Console and Bing Webmaster syncs; crawler requests also pass the proxy explicitly. The API and worker validate these settings at startup and fail closed when proxy enforcement is required but any client proxy variable is missing or mismatched.

Configured AI endpoints and OIDC issuer/JWKS/authorization/token/redirect URLs are parsed as absolute HTTPS endpoints with valid hostnames and ports. Userinfo, fragments, loopback and non-public literal IP addresses are rejected for OIDC. The AI adapter permits plain HTTP only for exact loopback hosts during local development; when proxy enforcement is enabled it requires a correctly configured proxy and a publicly resolving HTTPS endpoint. Hosted OIDC configuration also verifies that issuer, JWKS, authorization, token and redirect hosts resolve only to public IP addresses. The proxy remains the final DNS/IP enforcement boundary for every connection.

The proxy alone bridges the app network to a separate outbound network. It exposes two unpublished listeners: port 3128 for public website crawling, and port 3129 for application/provider integrations. The API listener permits only built-in Google, Bing, Microsoft login, OpenAI, Anthropic, Azure OpenAI and WordPress.com domains, plus operator-configured hostnames from `RANKBRIDGE_API_EGRESS_ALLOWED_HOSTS`. A DNS relay in the proxy container forwards app DNS queries through the proxy container's Docker-managed resolver.

The API is not directly published from its isolated container. A small Nginx ingress gateway forwards the host's loopback-bound port to the API. Its separate bridge network has IP masquerading disabled, and CI verifies that the gateway cannot open a direct public TCP connection. The gateway runs read-only, without Linux capabilities, and with no-new-privileges. Neither the Squid listener nor DNS relay is published to the host.

Squid permits HTTP/HTTPS and denies loopback, link-local, private, shared, documentation, multicast and reserved destination ranges. It uses the controlled DNS relay for destination resolution. CI checks the full IPv4/IPv6 destination-deny matrix and a synthetic hostname that resolves to a private address, alongside direct-egress blocking, successful proxied public HTTPS, private destination denial and API ingress reachability.

**Important deployment boundary:** this is a tested reference Docker Compose topology, not a production security certification. The synthetic DNS test proves that a hostname resolving to a private address is denied; it does not replace a time-varying DNS-rebinding assessment in the target environment. Kubernetes and other deployment platforms must implement equivalent network policies: API/worker egress only to the proxy and DNS relay, plus a separately controlled ingress path. Dynamic per-workspace SaaS allowlists, production DNS-rebinding tests, IPv4/IPv6 and cloud-metadata validation remain release gates.


## API and dashboard deployment

The self-hosted API requires a random `RANKBRIDGE_API_KEY` of at least 24 characters and compares bearer credentials using constant-time comparison. The browser dashboard keeps the key in page memory only; it does not write it to local or session storage. Use HTTPS and a reverse proxy with request-size limits before exposing the service. The current API is single-operator, uses SQLite, and runs background jobs inside the API process. It is not a hardened multi-tenant SaaS deployment. Do not expose it publicly without domain ownership verification, network egress controls, rate limiting, tenant-level authorization, durable job workers, secret rotation, backups, and a security review.


## Controlled application egress

- `RANKBRIDGE_EGRESS_PROXY`: HTTP(S) proxy URL used for crawler robots, sitemap and page requests.
- `RANKBRIDGE_API_EGRESS_PROXY`: optional separate HTTP(S) proxy for API/worker integrations; when omitted, the application falls back to `RANKBRIDGE_EGRESS_PROXY`.
- `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true`: fail closed if no valid proxy URL or matching HTTPX/urllib proxy environment is configured.
- Docker Compose builds the reference Squid/DNS relay from `deploy/egress-proxy`; crawler requests use `http://egress-proxy:3128`, while API and worker HTTPX/urllib integrations use the restricted `http://egress-proxy:3129` listener.
- API and worker set matching uppercase/lowercase HTTP(S) proxy variables to `RANKBRIDGE_API_EGRESS_PROXY` so HTTPX and urllib integrations use the restricted Squid listener. `NO_PROXY` contains only loopback hosts; internal service names are not exempted from proxying.
- API and worker validate required proxy settings at process startup. The worker's scheduled Search Console and Bing syncs therefore use the same controlled egress as crawler jobs.
- AI endpoint configuration allows HTTP only for exact loopback hosts in local development; hosted proxy-required mode requires a publicly resolving HTTPS endpoint.
- OIDC issuer, JWKS, authorization, token and redirect endpoints must be absolute HTTPS URLs with valid ports/hosts and no userinfo, fragments, loopback or non-public literal IPs.
- API and worker are attached only to the internal `crawler-private` network. The Squid/DNS relay is the only service attached to both that network and the outbound `proxy-egress` network.
- The relay listens on the private app network at `172.31.250.2:53` and forwards DNS through the proxy container's Docker-managed resolver. It includes a deterministic `rankbridge-rebind.invalid` test record resolving to a private address. DNS is not exposed to the host.
- Squid resolves destinations through that relay, rejects non-public destination ranges and restricts destination ports to 80 and 443. The API listener additionally enforces a domain allowlist; operators must add custom OIDC, WordPress, AI-provider and domain-verification hosts to `RANKBRIDGE_API_EGRESS_ALLOWED_HOSTS` as comma-separated DNS names.
- The Nginx ingress gateway is the only published application entry point. Its separate bridge network disables IP masquerading; CI verifies that it cannot establish a direct public TCP connection.
- The proxy is not published to the host. Do not attach untrusted containers to either proxy network.
- CI tests loopback, metadata, private, shared, documentation, multicast, reserved and IPv6 destinations plus the synthetic DNS-to-private case through the crawler listener. It also verifies that the API listener allows built-in/custom provider hosts and denies an unrelated public domain from both API and worker.
- Non-Compose deployments must apply equivalent API/worker-to-proxy and DNS-relay network policy plus a separately controlled ingress path. Provider-specific destination allowlists and production DNS-rebinding/IPv6 validation remain required.


## Search visibility sync limits

Manual Google Search Console and Bing Webmaster syncs are limited to 20 requests per organization per hour by default. Google Search Console period comparisons are separately limited to 20 requests per organization per hour. Each operation has an independent fixed-window bucket backed by the configured SQLite or Redis rate-limit backend. Limits are checked before refreshing provider credentials or making outbound provider requests. Configure `RANKBRIDGE_GSC_SYNCS_PER_HOUR`, `RANKBRIDGE_GSC_COMPARISONS_PER_HOUR` and `RANKBRIDGE_BING_SYNCS_PER_HOUR` to adjust the limits.

## Database backups

The `rankbridge db-backup` command uses SQLite's online backup API, checks integrity before publishing the file, writes through a temporary file and restricts permissions to the owner where supported. Backup files contain tenant data and encrypted integration credentials; encrypt them at rest and in transit, restrict access, store copies off-host and apply a retention policy. The `db-restore` command verifies the source before replacing a target, but operators must stop the API and worker before restoring the live database. Scheduled offsite backups, tested disaster recovery and hosted retention controls are not provided by these CLI commands.


## API rate limits

Authenticated API requests are limited per organization in the single-node SQLite database. Defaults are 120 requests per minute per organization and 600 per minute for the trusted operator key. Audit submissions have a separate hourly limit (30 per organization, 120 for the operator). Responses include `429 Too Many Requests`, `Retry-After` and rate-limit headers. The unauthenticated health endpoint is exempt. These fixed-window counters are shared across API processes using the same SQLite database, but they are not a multi-host distributed limiter; hosted multi-node deployments should use a shared Redis-backed limiter.


Anonymous `/auth/login` and `/auth/callback` requests also use fixed one-minute limits keyed by a SHA-256 digest of the client IP; raw addresses are not stored in the rate-limit table. Defaults are 10 login starts and 20 callbacks per minute per IP. Configure `RANKBRIDGE_OIDC_LOGIN_RATE_LIMIT_PER_MINUTE` and `RANKBRIDGE_OIDC_CALLBACK_RATE_LIMIT_PER_MINUTE` to tune them. The counters use the configured SQLite or Redis backend. The API must sit behind a trusted ingress that overwrites forwarded client-IP headers; do not expose the backend directly to untrusted networks, or clients could spoof their rate-limit identity.


## Resource-intensive operation limits

User-triggered AI audit analysis is limited to 10 runs per organization per hour by default. Configure `RANKBRIDGE_AI_ANALYSES_PER_HOUR` to tune the fixed one-hour window. The limit is consumed after the audit is confirmed to exist in the caller's workspace and is complete, immediately before invoking the configured AI provider. It uses the configured SQLite or Redis backend, so counters are shared across API replicas when Redis is enabled. A `429` response includes `Retry-After`.


## WordPress AI draft abuse controls

Creating WordPress content drafts is limited to 10 requests per organization per hour by default. Configure `RANKBRIDGE_WORDPRESS_DRAFTS_PER_HOUR` to tune the fixed one-hour window. The limit is consumed after the caller's browser session and write scope are verified, before decrypting the WordPress connection or making WordPress/AI provider requests. It uses the configured SQLite or Redis backend; a `429` response includes `Retry-After`.

Applying approved WordPress content drafts and rolling back verified changes each have a separate limit of 10 operations per organization per hour by default. Configure `RANKBRIDGE_WORDPRESS_WRITES_PER_HOUR` to tune both fixed one-hour windows. Each limit is consumed after the draft/execution, connection, write-mode and staging-host checks, before acquiring a post lock or making WordPress requests. Both use the configured SQLite or Redis backend; a `429` response includes `Retry-After`.

## Domain verification abuse controls

Creating domain-verification challenges is limited per project to 5 per hour by default, preventing repeated challenge rotation from invalidating an existing challenge. DNS TXT and HTTPS-file verification checks are limited to 10 attempts per challenge per minute by default. Configure `RANKBRIDGE_DOMAIN_VERIFICATION_CREATIONS_PER_HOUR` and `RANKBRIDGE_DOMAIN_VERIFICATION_ATTEMPTS_PER_MINUTE` to tune these fixed-window limits. Both limits use the configured SQLite or Redis backend; verification attempts are keyed by the opaque challenge ID, not by the submitted token.


## Shared rate limiting

Local single-process development uses the SQLite fixed-window limiter. Compose enables
`RANKBRIDGE_RATE_LIMIT_BACKEND=redis` and a private Redis service so API replicas
can share organization/operator request and audit-submission counters. Redis server
time is used to avoid per-replica clock skew, and Lua performs each increment and
window expiry atomically. Redis is not published to the host; protect its private
network and persistent volume as production data. For external multi-host deployments,
provide a trusted `RANKBRIDGE_REDIS_URL` over a protected network and keep Redis
authentication/TLS requirements aligned with your hosting environment. The API
refuses to start if Redis is selected but the URL is missing or Redis is unavailable.

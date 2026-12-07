# Security policy

Report vulnerabilities privately using GitHub's repository vulnerability reporting feature rather than a public issue.

The crawler blocks non-public IP resolutions, disables redirects, bounds response size and crawl depth, respects robots.txt, and never executes downloaded scripts. For deployments that require network-level protection, set `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true` and configure `RANKBRIDGE_EGRESS_PROXY` to an operator-controlled HTTP(S) egress proxy. The crawler routes its robots.txt, sitemap and page requests through that proxy; when proxy enforcement is required but the setting is absent, crawler requests fail closed. Local development remains direct by default.

The Docker Compose deployment includes a Squid sidecar under `deploy/egress-proxy`. The worker is configured to require it, the proxy port is not published to the host, and the Squid policy permits only HTTP/HTTPS while denying loopback, link-local, private, shared, documentation, multicast and reserved destination ranges. CI exercises the proxy from the worker and verifies that a request to the private RankBridge API service is denied.

**Important deployment boundary:** this proxy policy protects requests that are actually routed through Squid. Docker Compose does not prevent a compromised worker or other code from opening direct outbound connections that bypass the proxy. Production operators must add host/orchestrator firewall rules so the worker cannot reach the public network except through the approved proxy, then validate IPv4, IPv6, DNS-rebinding and cloud-metadata cases in the target environment. Do not claim production SSRF protection solely because the sidecar is running. Production also needs domain ownership verification, tenant isolation, quotas, and independent security review.

Only audit websites you own or are authorized to assess.


## API and dashboard deployment

The self-hosted API requires a random `RANKBRIDGE_API_KEY` of at least 24 characters and compares bearer credentials using constant-time comparison. The browser dashboard keeps the key in page memory only; it does not write it to local or session storage. Use HTTPS and a reverse proxy with request-size limits before exposing the service. The current API is single-operator, uses SQLite, and runs background jobs inside the API process. It is not a hardened multi-tenant SaaS deployment. Do not expose it publicly without domain ownership verification, network egress controls, rate limiting, tenant-level authorization, durable job workers, secret rotation, backups, and a security review.


## Controlled crawler egress

- `RANKBRIDGE_EGRESS_PROXY`: HTTP(S) proxy URL used for crawler robots, sitemap and page requests.
- `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true`: fail closed if no proxy URL is configured.
- Docker Compose builds the reference Squid proxy from `deploy/egress-proxy`; the worker is configured to require it and uses `http://egress-proxy:3128`.
- The proxy is not published to the host. Do not expose its unauthenticated port publicly or attach untrusted containers to its network.
- The Squid ACLs reject non-public destination ranges and restrict destination ports to 80 and 443. The CI container smoke test verifies that a private Compose service cannot be reached through the proxy.
- A separate host/orchestrator egress firewall is still required to prevent direct-connection bypass from the worker. Validate policy behavior, DNS rebinding and IPv6 in the actual production network before treating the deployment as hardened.

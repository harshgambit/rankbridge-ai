# Security policy

Report vulnerabilities privately using GitHub's repository vulnerability reporting feature rather than a public issue.

The crawler blocks non-public IP resolutions, disables redirects, bounds response size and crawl depth, respects robots.txt, and never executes downloaded scripts. In deployments that require proxy enforcement, set `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true` and configure `RANKBRIDGE_EGRESS_PROXY`. When the proxy is required but missing, crawler requests fail closed. Local development remains direct by default.

The Docker Compose deployment includes a Squid sidecar under `deploy/egress-proxy`. The worker is attached only to an `internal: true` network with no default route. The proxy alone bridges that network to a separate outbound network. A small DNS relay in the proxy container forwards worker DNS queries through the proxy container's Docker-managed resolver; this preserves hostname resolution without giving the worker a public route. The proxy listener is not published to the host. Squid permits HTTP/HTTPS and denies loopback, link-local, private, shared, documentation, multicast and reserved destination ranges.

CI verifies that worker DNS resolution works, direct public TCP connections fail, public HTTPS succeeds through Squid, and private proxy destinations are denied. This is a reference Compose topology, not a substitute for production security review.

**Important deployment boundary:** Kubernetes and other deployment platforms must implement equivalent network policies: worker egress only to the proxy and DNS relay, and proxy egress only to approved public destinations/ports. The API service still has its own outbound connectivity for OAuth and other integrations; those integrations need separate destination allowlists and egress controls before a hosted multi-tenant launch. Validate DNS rebinding, IPv4, IPv6 and cloud-metadata protections in the actual production environment.

Only audit websites you own or are authorized to assess.


## API and dashboard deployment

The self-hosted API requires a random `RANKBRIDGE_API_KEY` of at least 24 characters and compares bearer credentials using constant-time comparison. The browser dashboard keeps the key in page memory only; it does not write it to local or session storage. Use HTTPS and a reverse proxy with request-size limits before exposing the service. The current API is single-operator, uses SQLite, and runs background jobs inside the API process. It is not a hardened multi-tenant SaaS deployment. Do not expose it publicly without domain ownership verification, network egress controls, rate limiting, tenant-level authorization, durable job workers, secret rotation, backups, and a security review.


## Controlled crawler egress

- `RANKBRIDGE_EGRESS_PROXY`: HTTP(S) proxy URL used for crawler robots, sitemap and page requests.
- `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true`: fail closed if no proxy URL is configured.
- Docker Compose builds the reference Squid proxy from `deploy/egress-proxy`; the worker requires it at `http://egress-proxy:3128`.
- The worker is attached only to the internal `crawler-private` network. The Squid/DNS relay is the only service attached to both that network and the outbound `proxy-egress` network.
- The relay listens on the private worker network at `172.31.250.2:53` and forwards DNS through the proxy container's Docker-managed resolver. DNS is not exposed to the host.
- The proxy is not published to the host. Do not attach untrusted containers to either proxy network.
- Squid rejects non-public destination ranges and restricts destination ports to 80 and 443.
- CI verifies that the worker can resolve public hostnames through the relay, cannot open direct public TCP connections, can reach a public HTTPS site through Squid, and cannot reach a private proxy address through Squid.
- Non-Compose deployments must apply equivalent worker-to-proxy and DNS-relay network policy. API outbound integrations are a separate egress boundary and remain a production hardening task.

# Security policy

Report vulnerabilities privately using GitHub's repository vulnerability reporting feature rather than a public issue.

The crawler blocks non-public IP resolutions, disables redirects, bounds response size and crawl depth, respects robots.txt, and never executes downloaded scripts. In deployments that require proxy enforcement, set `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true` and configure `RANKBRIDGE_EGRESS_PROXY`. When the proxy is required but missing, crawler requests fail closed. Local development remains direct by default.

The Docker Compose deployment includes a Squid sidecar under `deploy/egress-proxy`. Both the API and worker are attached only to an `internal: true` network with no default route. The API's HTTP(S) client environment variables route provider, OIDC, WordPress and AI requests through Squid; the worker's crawler uses its explicit proxy setting. The proxy alone bridges the app network to a separate outbound network. A DNS relay in the proxy container forwards app DNS queries through the proxy container's Docker-managed resolver.

The API is not directly published from its isolated container. A small Nginx ingress gateway forwards the host's loopback-bound port to the API. Its separate bridge network has IP masquerading disabled, and CI verifies that the gateway cannot open a direct public TCP connection. The gateway runs read-only, without Linux capabilities, and with no-new-privileges. Neither the Squid listener nor DNS relay is published to the host.

Squid permits HTTP/HTTPS and denies loopback, link-local, private, shared, documentation, multicast and reserved destination ranges. CI verifies that API and worker DNS resolution works, direct public TCP connections fail from both app containers, public HTTPS succeeds through Squid, private proxy destinations are denied, the API remains reachable through the ingress gateway, and the gateway has no direct public egress.

**Important deployment boundary:** this is a tested reference Docker Compose topology, not a production security certification. Kubernetes and other deployment platforms must implement equivalent network policies: API/worker egress only to the proxy and DNS relay, plus a separately controlled ingress path. Provider-specific hostname allowlists, production DNS-rebinding tests, IPv4/IPv6 and cloud-metadata validation remain release gates.


## API and dashboard deployment

The self-hosted API requires a random `RANKBRIDGE_API_KEY` of at least 24 characters and compares bearer credentials using constant-time comparison. The browser dashboard keeps the key in page memory only; it does not write it to local or session storage. Use HTTPS and a reverse proxy with request-size limits before exposing the service. The current API is single-operator, uses SQLite, and runs background jobs inside the API process. It is not a hardened multi-tenant SaaS deployment. Do not expose it publicly without domain ownership verification, network egress controls, rate limiting, tenant-level authorization, durable job workers, secret rotation, backups, and a security review.


## Controlled application egress

- `RANKBRIDGE_EGRESS_PROXY`: HTTP(S) proxy URL used for crawler robots, sitemap and page requests.
- `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true`: fail closed if no crawler proxy URL is configured.
- Docker Compose builds the reference Squid/DNS relay from `deploy/egress-proxy`; API and worker use `http://egress-proxy:3128`.
- API `HTTP_PROXY`/`HTTPS_PROXY` settings route standard HTTPX/urllib integration traffic through Squid; localhost and Compose service names are in `NO_PROXY`.
- API and worker are attached only to the internal `crawler-private` network. The Squid/DNS relay is the only service attached to both that network and the outbound `proxy-egress` network.
- The relay listens on the private app network at `172.31.250.2:53` and forwards DNS through the proxy container's Docker-managed resolver. DNS is not exposed to the host.
- The Nginx ingress gateway is the only published application entry point. Its separate bridge network disables IP masquerading; CI verifies that it cannot establish a direct public TCP connection.
- The proxy is not published to the host. Do not attach untrusted containers to either proxy network.
- Squid rejects non-public destination ranges and restricts destination ports to 80 and 443.
- CI verifies that API and worker can resolve public hostnames through the relay, cannot open direct public TCP connections, can reach a public HTTPS site through Squid, and cannot reach a private proxy address through Squid.
- Non-Compose deployments must apply equivalent API/worker-to-proxy and DNS-relay network policy plus a separately controlled ingress path. Provider-specific destination allowlists and production DNS-rebinding/IPv6 validation remain required.

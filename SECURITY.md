# Security policy

Report vulnerabilities privately using GitHub's repository vulnerability reporting feature rather than a public issue.

The crawler blocks non-public IP resolutions, disables redirects, bounds response size and crawl depth, respects robots.txt, and never executes downloaded scripts. For deployments that require network-level protection, set `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true` and configure `RANKBRIDGE_EGRESS_PROXY` to an operator-controlled HTTP(S) egress proxy. The crawler routes its robots.txt, sitemap and page requests through that proxy; when proxy enforcement is required but the setting is absent, crawler requests fail closed. The proxy itself MUST resolve destinations and reject loopback, private, link-local, multicast, reserved and cloud-metadata ranges at connection time, including after DNS changes. Do not treat an ordinary forward proxy without destination ACLs as an SSRF defense. Local development remains direct by default. Production also needs domain ownership verification, tenant isolation, quotas, and independent security review.

Only audit websites you own or are authorized to assess.


## API and dashboard deployment

The self-hosted API requires a random `RANKBRIDGE_API_KEY` of at least 24 characters and compares bearer credentials using constant-time comparison. The browser dashboard keeps the key in page memory only; it does not write it to local or session storage. Use HTTPS and a reverse proxy with request-size limits before exposing the service. The current API is single-operator, uses SQLite, and runs background jobs inside the API process. It is not a hardened multi-tenant SaaS deployment. Do not expose it publicly without domain ownership verification, network egress controls, rate limiting, tenant-level authorization, durable job workers, secret rotation, backups, and a security review.


## Controlled crawler egress

- `RANKBRIDGE_EGRESS_PROXY`: optional HTTP(S) proxy URL used for every crawler robots, sitemap and page request.
- `RANKBRIDGE_REQUIRE_EGRESS_PROXY=true`: fail closed if no proxy URL is configured. Enable this in hosted/container deployments.
- Configure the proxy's network ACLs to resolve each destination itself and deny private, loopback, link-local, reserved and metadata-service ranges at connection time. The application cannot guarantee this policy on behalf of an arbitrary proxy.
- Keep the proxy on a private service network and do not expose its unauthenticated port publicly. Restrict proxy access to the RankBridge worker/API containers.

# Security policy

Report vulnerabilities privately using GitHub's repository vulnerability reporting feature rather than a public issue.

The crawler blocks non-public IP resolutions, disables redirects, bounds response size and crawl depth, respects robots.txt, and never executes downloaded scripts. These controls are not sufficient by themselves for a multi-tenant hosted crawler: production deployment also needs network-level egress filtering, domain ownership verification, tenant isolation, quotas, and security review. DNS rebinding and deployment-specific routing remain areas for hardening.

Only audit websites you own or are authorized to assess.


## API and dashboard deployment

The self-hosted API requires a random `RANKBRIDGE_API_KEY` of at least 24 characters and compares bearer credentials using constant-time comparison. The browser dashboard keeps the key in page memory only; it does not write it to local or session storage. Use HTTPS and a reverse proxy with request-size limits before exposing the service. The current API is single-operator, uses SQLite, and runs background jobs inside the API process. It is not a hardened multi-tenant SaaS deployment. Do not expose it publicly without domain ownership verification, network egress controls, rate limiting, tenant-level authorization, durable job workers, secret rotation, backups, and a security review.

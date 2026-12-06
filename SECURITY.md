# Security policy

Report vulnerabilities privately using GitHub's repository vulnerability reporting feature rather than a public issue.

The crawler blocks non-public IP resolutions, disables redirects, bounds response size and crawl depth, respects robots.txt, and never executes downloaded scripts. These controls are not sufficient by themselves for a multi-tenant hosted crawler: production deployment also needs network-level egress filtering, domain ownership verification, tenant isolation, quotas, and security review. DNS rebinding and deployment-specific routing remain areas for hardening.

Only audit websites you own or are authorized to assess.

# RankBridge AI

**Practical SEO + Answer Engine Optimization (AEO) audits for the web.**

RankBridge AI is an open-source Python toolkit that crawls a website, identifies observable technical SEO and answer-readiness issues, prioritizes recommendations, and exports reports. It is designed as the foundation for a Python SDK, hosted platform, and MCP integration.

> RankBridge reports measurable site signals; it does not promise search rankings, indexing, or citations in AI answers.

## Quick start

Requires Python 3.11+.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
rankbridge audit https://example.com --max-pages 30
```

The audit writes `rankbridge-report.json` and `rankbridge-report.html` in the current directory. Regenerate the HTML with `rankbridge report --format html`.

## Current checks

- Bounded same-host crawling from the start URL and discovered sitemap URLs
- HTTP response status
- Missing or unusually long page titles
- Missing meta descriptions and canonical links
- Missing H1 headings and basic heading structure
- Images with missing or empty alt attributes
- Internal links and main-content landmark presence
- Robots meta `noindex` directives
- JSON-LD syntax parsing

AEO heuristics are advisory, not a measure of whether an AI system will cite a page.

## Safety

- Only absolute HTTP(S) URLs are accepted.
- Non-public IP resolutions and localhost are blocked before requests.
- Redirects are not followed.
- `robots.txt` is respected by default.
- Page count, crawl depth, timeout and response size are bounded.
- Downloaded JavaScript is never executed.
- This MVP produces recommendations only; it does not modify websites or CMS content.

**Deployment warning:** application-level DNS checks alone cannot fully prevent DNS rebinding. A production hosted crawler needs network-level egress filtering, domain ownership verification, tenant isolation, quotas, and security review. Only audit websites you own or are authorized to assess.

## Project status

Early MVP: Python CLI, crawler, sitemap seeding, deterministic audit engine, JSON/HTML reporting, and initial tests. JavaScript rendering, authenticated API, hosted dashboard, CMS integrations, approval workflows, historical monitoring, and MCP server are planned—not yet implemented.

## Development

```powershell
python -m pip install -e ".[dev]"
pytest
```

## License

MIT. See [LICENSE](LICENSE).

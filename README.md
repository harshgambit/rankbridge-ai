# RankBridge AI

**Practical SEO + Answer Engine Optimization (AEO) audits for the web.**

RankBridge AI is an open-source Python toolkit that crawls a website, identifies observable technical SEO and answer-readiness issues, prioritizes recommendations, and exports an HTML report. It is designed as the foundation for a Python SDK, hosted platform, and MCP integration.

> RankBridge reports measurable site signals; it does not promise search rankings, indexing, or citations in AI answers. AI visibility must be measured separately using supported provider data or clearly documented manual tests.

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e .
rankbridge audit https://example.com --max-pages 30
rankbridge report --format html
```

The audit writes `rankbridge-report.json` and `rankbridge-report.html` in the current directory.

## What it checks

- HTTP status, page titles and descriptions
- Canonical URLs, robots directives and heading structure
- Internal links, image alternative text, sitemap discovery
- Structured data presence and basic JSON-LD parsing
- Answer readiness signals: descriptive headings, concise answer-like sections, author/date signals, and entity/contact cues

Checks are deterministic and explain their evidence. AEO heuristics are advisory, not a measure of whether an AI system will cite a page.

## Safe by design

- Public HTTP(S) targets only; private, loopback, link-local and reserved IP destinations are blocked.
- `robots.txt` is respected by default.
- Crawl depth, page count, timeout and response size are bounded.
- No downloaded JavaScript is executed.
- This MVP produces recommendations only. It does not modify websites or CMS content.

Only audit websites you own or are authorized to assess. Before deploying a hosted crawler, add domain verification, tenant isolation, job quotas, network egress controls, and security review.

## Project status

Early MVP. The Python CLI and audit engine are the first deliverable. Hosted dashboard, authenticated API, CMS integrations, approval workflows, historical monitoring, and MCP server are planned and are not yet implemented.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```

## License

MIT. See [LICENSE](LICENSE).

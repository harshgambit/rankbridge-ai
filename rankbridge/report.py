import html
from pathlib import Path
from .models import AuditReport


def write_json(report: AuditReport, path="rankbridge-report.json"):
    p = Path(path)
    p.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return p


def write_html(report: AuditReport, path="rankbridge-report.html"):
    rows = []
    for f in sorted(report.findings, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x.severity, 4)):
        cells = [f.severity.upper(), f.category, f.title, f.url, f.detail, f.recommendation]
        rows.append("<tr>" + "".join("<td>" + html.escape(str(c)) + "</td>" for c in cells) + "</tr>")
    body = "".join(rows) or '<tr><td colspan="6">No findings.</td></tr>'
    sitemap_rows = "".join("<li>" + html.escape(url) + "</li>" for url in report.sitemap_urls_not_crawled[:100])
    robots_rows = "".join("<li>" + html.escape(url) + "</li>" for url in report.robots_blocked_urls[:100])
    redirect_rows = "".join(
        "<li>" + html.escape(item.get("url", "")) + " → HTTP " +
        html.escape(item.get("status", "")) + " · Location: " +
        html.escape(item.get("location", "")) + "</li>"
        for item in report.redirect_responses[:100]
    )
    doc = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>RankBridge AI audit</title><style>body{{font:16px system-ui;max-width:1200px;margin:40px auto;padding:0 18px;color:#202735}}header{{padding:24px;background:#eef3ff;border-radius:16px}}.score{{font-size:2.5rem;font-weight:700}}table{{border-collapse:collapse;width:100%;margin-top:24px}}th,td{{text-align:left;padding:12px;border-bottom:1px solid #ddd;vertical-align:top;overflow-wrap:anywhere}}th{{background:#f5f6f8}}section{{margin-top:28px}}code{{overflow-wrap:anywhere}}</style>
<body><header><h1>RankBridge AI audit</h1><p>{html.escape(report.target)}</p><div class="score">{report.score}/100</div><p>{report.pages_crawled} crawled · {report.pages_skipped} skipped</p></header>
<p>This heuristic score is not a ranking prediction or AI citation probability.</p>
<section><h2>Coverage and indexability evidence</h2>
<p>Sitemap URLs: {report.sitemap_urls_crawled} crawled / {report.sitemap_urls_discovered} discovered. Not-crawled sitemap URLs: {len(report.sitemap_urls_not_crawled)}. Robots-blocked URLs: {len(report.robots_blocked_urls)}. Redirect responses not followed: {len(report.redirect_responses)}.</p>
<p><strong>Important:</strong> sitemap inclusion, crawl permission, HTTP response, canonical signals and noindex directives are observations—not confirmation that a search engine has indexed or excluded a URL.</p>
<h3>Sitemap URLs not crawled (reason not inferred)</h3><ul>{sitemap_rows or '<li>None recorded.</li>'}</ul>
<h3>URLs blocked by robots.txt for this crawler</h3><ul>{robots_rows or '<li>None recorded.</li>'}</ul>
<h3>Redirect responses (not followed)</h3><ul>{redirect_rows or '<li>None recorded.</li>'}</ul></section>
<section><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>URL</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody>{body}</tbody></table></section>
<section><h2>Notes</h2><ul>{''.join('<li>'+html.escape(n)+'</li>' for n in report.notes)}</ul></section></body></html>"""
    p = Path(path)
    p.write_text(doc, encoding="utf-8")
    return p

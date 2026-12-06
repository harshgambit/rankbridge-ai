import html
from pathlib import Path
from .models import AuditReport

def write_json(report: AuditReport, path="rankbridge-report.json"):
    p = Path(path)
    p.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return p

def write_html(report: AuditReport, path="rankbridge-report.html"):
    rows = []
    for f in sorted(report.findings, key=lambda x: {"critical":0,"high":1,"medium":2,"low":3}.get(x.severity,4)):
        cells = [f.severity.upper(), f.category, f.title, f.url, f.detail, f.recommendation]
        rows.append("<tr>" + "".join("<td>" + html.escape(str(c)) + "</td>" for c in cells) + "</tr>")
    body = "".join(rows) or '<tr><td colspan="6">No findings.</td></tr>'
    doc = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>RankBridge AI audit</title><style>body{{font:16px system-ui;max-width:1200px;margin:40px auto;padding:0 18px;color:#202735}}header{{padding:24px;background:#eef3ff;border-radius:16px}}.score{{font-size:2.5rem;font-weight:700}}table{{border-collapse:collapse;width:100%;margin-top:24px}}th,td{{text-align:left;padding:12px;border-bottom:1px solid #ddd;vertical-align:top;overflow-wrap:anywhere}}th{{background:#f5f6f8}}</style>
<body><header><h1>RankBridge AI audit</h1><p>{html.escape(report.target)}</p><div class="score">{report.score}/100</div><p>{report.pages_crawled} crawled · {report.pages_skipped} skipped</p></header>
<p>This heuristic score is not a ranking prediction or AI citation probability.</p><table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>URL</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody>{body}</tbody></table>
<h2>Notes</h2><ul>{''.join('<li>'+html.escape(n)+'</li>' for n in report.notes)}</ul></body></html>"""
    p = Path(path)
    p.write_text(doc, encoding="utf-8")
    return p

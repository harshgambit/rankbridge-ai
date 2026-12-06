import json
from pathlib import Path
import typer
from rich.console import Console
from rich.table import Table
from . import __version__
from .crawler import SiteCrawler, discover_sitemap
from .analyzer import build_report
from .report import write_html, write_json
from .fixes import build_fix_plan, write_fix_plan
from .models import AuditReport
from .visibility import import_visibility_csv
from .ai_analysis import analyze_report_with_ai

app = typer.Typer(help="Audit a website for technical SEO and answer-readiness signals.")
console = Console()


@app.command()
def audit(url: str, max_pages: int = typer.Option(30, min=1, max=500),
          max_depth: int = typer.Option(2, min=0, max=10), timeout: float = typer.Option(10.0, min=1, max=60)):
    """Crawl a site and export JSON and HTML reports."""
    try:
        sitemap_urls = discover_sitemap(url, timeout=timeout)
        crawler = SiteCrawler(max_pages, max_depth, timeout)
        pages, skipped, notes = crawler.crawl(url, seed_urls=sitemap_urls)
        notes.append(f"Seeded crawl with {len(sitemap_urls)} same-host sitemap URL(s).")
        report = build_report(url, pages, skipped, notes, sitemap_urls, crawler.diagnostics)
        write_json(report)
        write_html(report)
    except (ValueError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"Audit complete · score {report.score}/100 · {report.pages_crawled} pages")
    console.print(f"Sitemap coverage · {report.sitemap_urls_crawled}/{report.sitemap_urls_discovered} discovered URLs crawled")
    console.print(f"Robots blocked · {len(report.robots_blocked_urls)} URL(s) · redirects skipped · {len(report.redirect_responses)}")
    table = Table("Severity", "Finding", "URL")
    for f in report.findings[:25]:
        table.add_row(f.severity, f.title, f.url)
    console.print(table)
    console.print("Saved rankbridge-report.json and rankbridge-report.html")


@app.command()
def fixes(
    input_file: Path = typer.Option(Path("rankbridge-report.json"), "--input", help="Path to an audit JSON report."),
    output_file: Path = typer.Option(Path("rankbridge-fix-plan.json"), "--output", help="Where to write the preview plan."),
):
    """Generate a preview-only remediation plan; does not modify the website."""
    if not input_file.is_file():
        raise typer.BadParameter(f"Audit report not found: {input_file}. Run 'rankbridge audit' first.")
    try:
        report = AuditReport.model_validate_json(input_file.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise typer.BadParameter(f"Could not read a valid audit report: {exc}") from exc
    plan = build_fix_plan(report)
    write_fix_plan(plan, output_file)
    table = Table("Risk", "Approval", "Proposal", "URL")
    for item in plan.proposals[:30]:
        table.add_row(item.risk, "Required" if item.requires_approval else "Review", item.title, item.url)
    console.print(table)
    console.print(f"Saved {output_file} · {len(plan.proposals)} proposal(s) · {len(plan.unsupported_findings)} manual review item(s)")
    console.print("Preview only: no website or CMS changes were made.")


@app.command()
def report(format: str = typer.Option("html", help="html or json")):
    """Re-export the saved JSON audit report."""
    path = Path("rankbridge-report.json")
    if not path.exists():
        raise typer.BadParameter("Run audit first; no JSON report found.")
    data = AuditReport.model_validate_json(path.read_text(encoding="utf-8"))
    if format == "html":
        console.print(f"Wrote {write_html(data)}")
    elif format == "json":
        console.print(f"Wrote {write_json(data)}")
    else:
        raise typer.BadParameter("format must be html or json")


@app.command()
def version():
    console.print(f"RankBridge AI {__version__}")


@app.command()
def visibility(
    input_file: Path = typer.Argument(..., exists=True, readable=True, help="Search Console performance CSV export."),
    output_file: Path = typer.Option(Path("rankbridge-visibility.json"), "--output", help="Output JSON path."),
):
    """Summarize imported Search Console query or page performance metrics."""
    try:
        report = import_visibility_csv(input_file)
        output_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    except (ValueError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"Imported {report.rows_imported} row(s) · rejected {report.rows_rejected}")
    console.print(f"Clicks {report.clicks:g} · impressions {report.impressions:g} · CTR {report.ctr:.2%}")
    console.print(f"Impression-weighted average position {report.average_position:.2f}")
    console.print(f"Saved {output_file}")
    console.print("These are imported Search Console metrics, not RankBridge heuristic scores.")


@app.command("analyze-ai")
def analyze_ai(
    input_file: Path = typer.Option(Path("rankbridge-report.json"), "--input", help="Audit JSON to analyze."),
    output_file: Path = typer.Option(Path("rankbridge-ai-analysis.json"), "--output", help="AI analysis output JSON."),
):
    """Analyze an existing audit using an explicitly configured AI provider."""
    if not input_file.is_file():
        raise typer.BadParameter(f"Audit report not found: {input_file}")
    try:
        report_data = AuditReport.model_validate_json(input_file.read_text(encoding="utf-8"))
        analysis = analyze_report_with_ai(report_data)
        output_file.write_text(analysis.model_dump_json(indent=2), encoding="utf-8")
    except (ValueError, OSError, RuntimeError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"Saved evidence-grounded AI analysis to {output_file}")
    console.print("AI output is advisory; no website changes were made.")


if __name__ == "__main__":
    app()

"""Optional MCP server exposing read-only RankBridge audit tools.

Install with: python -m pip install -e ".[mcp]"
Run with: rankbridge-mcp
"""
import json

from mcp.server.fastmcp import FastMCP
from pydantic import ValidationError

from .audit import AuditOptions, audit_site
from .ai_analysis import analyze_report_with_ai
from .fixes import build_fix_plan
from .models import AuditReport

server = FastMCP(
    "RankBridge AI",
    instructions=(
        "Run read-only technical SEO and answer-readiness audits. "
        "Audit only websites the user owns or is authorized to assess. "
        "Fix plans are previews; never claim to have changed a website."
    ),
)


@server.tool()
def audit_website(
    url: str,
    max_pages: int = 30,
    max_depth: int = 2,
    timeout: float = 10.0,
) -> str:
    """Audit an authorized public website and return a structured JSON report."""
    try:
        options = AuditOptions(max_pages=max_pages, max_depth=max_depth, timeout=timeout)
        report = audit_site(url, options)
        return report.model_dump_json(indent=2)
    except (ValidationError, ValueError) as exc:
        return json.dumps({"error": str(exc)})


@server.tool()
def preview_fix_plan(report_json: str) -> str:
    """Build a human-reviewable, preview-only remediation plan from an audit JSON report."""
    try:
        report = AuditReport.model_validate_json(report_json)
        plan = build_fix_plan(report)
        return plan.model_dump_json(indent=2)
    except (ValidationError, ValueError) as exc:
        return json.dumps({"error": str(exc)})


@server.tool()
def analyze_audit_with_ai(report_json: str) -> str:
    """Create evidence-grounded advisory analysis using configured AI provider credentials."""
    try:
        report = AuditReport.model_validate_json(report_json)
        analysis = analyze_report_with_ai(report)
        return analysis.model_dump_json(indent=2)
    except (ValidationError, ValueError, RuntimeError) as exc:
        return json.dumps({"error": str(exc)})


def run() -> None:
    """Start the MCP server over stdio."""
    server.run(transport="stdio")

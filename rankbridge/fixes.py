"""Preview-only, deterministic remediation planning.

This module never edits a website. Proposals are guidance for a human operator.
"""
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
import json

from pydantic import BaseModel, Field

from .models import AuditReport, Finding


Risk = Literal["low", "medium", "high"]


class FixProposal(BaseModel):
    finding_code: str
    title: str
    url: str
    proposed_change: str
    before: str
    after: str
    risk: Risk
    requires_approval: bool = True
    reversible: bool = True
    status: Literal["preview_only"] = "preview_only"
    notes: list[str] = Field(default_factory=list)


class FixPlan(BaseModel):
    target: str
    generated_at: str
    proposals: list[FixProposal]
    unsupported_findings: list[dict[str, str]] = Field(default_factory=list)
    disclaimer: str = (
        "Preview only. No files, pages, metadata, or CMS settings were changed. "
        "Review every proposal before implementation."
    )


# Only propose narrowly-scoped, human-reviewable changes. Never invent page copy.
_RULES: dict[str, dict] = {
    "CANONICAL_MULTIPLE": {
        "title": "Resolve multiple canonical declarations",
        "change": "Inspect the rendered HTML and templates, then retain one canonical declaration that matches the intended preferred URL.",
        "risk": "high", "approval": True,
        "notes": ["Conflicting canonical signals can make URL consolidation ambiguous."],
    },
    "SITEMAP_CANONICAL_MISMATCH": {
        "title": "Align sitemap and canonical signals",
        "change": "Confirm the preferred canonical URL and ensure the sitemap lists the intended canonical URL.",
        "risk": "high", "approval": True,
        "notes": ["Do not change sitemap or canonical values until the intended URL is verified."],
    },
    "CANONICAL_INVALID": {
        "title": "Correct canonical URL format",
        "change": "Set a valid absolute HTTP(S) canonical URL only after confirming the preferred URL.",
        "risk": "high", "approval": True,
        "notes": ["Canonical mistakes can affect indexing and signal consolidation."],
    },
    "CANONICAL_CROSS_HOST": {
        "title": "Review cross-host canonical",
        "change": "Verify that the cross-domain canonical is intentional and that both domains are controlled appropriately.",
        "risk": "high", "approval": True,
        "notes": ["Cross-domain canonicals can consolidate signals across hosts."],
    },
    "DUPLICATE_TITLE": {
        "title": "Resolve duplicate page titles",
        "change": "Create distinct, accurate titles for pages with genuinely different content or intent.",
        "risk": "low", "approval": False,
    },
    "DUPLICATE_DESCRIPTION": {
        "title": "Resolve duplicate meta descriptions",
        "change": "Write page-specific factual descriptions for pages with different purposes.",
        "risk": "low", "approval": False,
    },
    "TITLE_MISSING": {
        "title": "Add a unique page title",
        "change": "Draft a concise, page-specific title based on the page's actual subject.",
        "risk": "medium", "approval": True,
        "notes": ["The crawler does not know the intended brand wording or target query."],
    },
    "TITLE_LONG": {
        "title": "Review title length",
        "change": "Review the existing title for unnecessary wording; preserve its meaning and brand.",
        "risk": "low", "approval": False,
        "notes": ["A 60-character threshold is a heuristic, not a search-engine limit."],
    },
    "DESCRIPTION_MISSING": {
        "title": "Draft a meta description",
        "change": "Write a factual page-specific summary using verified page content.",
        "risk": "low", "approval": False,
        "notes": ["Descriptions may be rewritten by search engines."],
    },
    "CANONICAL_MISSING": {
        "title": "Review canonical URL",
        "change": "Determine the preferred indexable URL, then add a self-referencing canonical only if appropriate.",
        "risk": "high", "approval": True,
        "notes": ["Incorrect canonicals can consolidate signals to the wrong URL."],
    },
    "H1_MISSING": {
        "title": "Add a primary heading",
        "change": "Add one clear H1 that accurately describes the page's main content.",
        "risk": "medium", "approval": True,
    },
    "IMAGE_ALT_MISSING": {
        "title": "Review image alternative text",
        "change": "Add concise alt text to informative images; keep decorative images with empty alt text.",
        "risk": "low", "approval": False,
        "notes": ["Alt text must describe each image in context; do not keyword-stuff."],
    },
    "NO_INTERNAL_LINKS": {
        "title": "Review internal linking",
        "change": "Add relevant contextual links to related pages where they help visitors navigate.",
        "risk": "low", "approval": False,
    },
    "X_ROBOTS_NOINDEX": {
        "title": "Verify X-Robots-Tag noindex intent",
        "change": "Confirm whether the response should be excluded from indexing; change server or CDN headers only when explicitly intended.",
        "risk": "high", "approval": True,
        "notes": ["This directive can affect indexing independently of HTML metadata."],
    },
    "META_NOINDEX": {
        "title": "Verify noindex intent",
        "change": "Confirm whether the page should be excluded from search indexing; remove noindex only if explicitly intended to be indexable.",
        "risk": "high", "approval": True,
        "notes": ["Changing indexability can materially affect search visibility."],
    },
    "JSONLD_INVALID": {
        "title": "Repair JSON-LD syntax",
        "change": "Correct the JSON syntax while preserving verified properties and values; validate the resulting structured data.",
        "risk": "medium", "approval": True,
        "notes": ["This finding checks JSON syntax, not schema.org semantic validity."],
    },
    "AEO_HEADINGS_MISSING": {
        "title": "Improve content structure",
        "change": "Organize existing content under descriptive headings without adding unsupported claims.",
        "risk": "low", "approval": False,
    },
    "MAIN_LANDMARK_MISSING": {
        "title": "Add a main content landmark",
        "change": "Wrap the primary page content in an appropriate main landmark, checking for duplicates.",
        "risk": "medium", "approval": True,
    },
    "HTTP_STATUS": {
        "title": "Investigate HTTP response",
        "change": "Inspect hosting, routing, and intended status behavior before changing redirects or response codes.",
        "risk": "high", "approval": True,
        "notes": ["No redirect or server configuration change is proposed automatically."],
    },
}


def _proposal(finding: Finding) -> FixProposal | None:
    rule = _RULES.get(finding.code)
    if rule is None:
        return None
    return FixProposal(
        finding_code=finding.code,
        title=rule["title"],
        url=finding.url,
        proposed_change=rule["change"],
        before=finding.detail,
        after=rule["change"],
        risk=rule["risk"],
        requires_approval=rule["approval"],
        reversible=rule["risk"] != "high",
        notes=rule.get("notes", []),
    )


def build_fix_plan(report: AuditReport) -> FixPlan:
    proposals: list[FixProposal] = []
    unsupported: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for finding in report.findings:
        key = (finding.code, finding.url)
        if key in seen:
            continue
        seen.add(key)
        proposal = _proposal(finding)
        if proposal is None:
            unsupported.append({
                "finding_code": finding.code,
                "url": finding.url,
                "reason": "No vetted remediation rule exists; manual review required.",
            })
        else:
            proposals.append(proposal)
    return FixPlan(
        target=report.target,
        generated_at=datetime.now(timezone.utc).isoformat(),
        proposals=proposals,
        unsupported_findings=unsupported,
    )


def write_fix_plan(plan: FixPlan, path: str | Path = "rankbridge-fix-plan.json") -> Path:
    output = Path(path)
    output.write_text(json.dumps(plan.model_dump(mode="json"), indent=2), encoding="utf-8")
    return output

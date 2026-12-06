from rankbridge.fixes import build_fix_plan
from rankbridge.models import AuditReport, Finding


def finding(code: str, url: str = "https://example.com/"):
    return Finding(
        code=code, category="technical", severity="medium",
        title=code, detail="Observed condition",
        recommendation="Existing recommendation", url=url,
    )


def report(*items):
    return AuditReport(target="https://example.com", pages_crawled=1, findings=list(items))


def test_low_risk_recommendation_does_not_require_approval():
    plan = build_fix_plan(report(finding("DESCRIPTION_MISSING")))
    proposal = plan.proposals[0]
    assert proposal.risk == "low"
    assert proposal.requires_approval is False
    assert proposal.status == "preview_only"


def test_high_risk_changes_require_approval_and_are_not_reversible_by_default():
    plan = build_fix_plan(report(finding("CANONICAL_MISSING")))
    proposal = plan.proposals[0]
    assert proposal.risk == "high"
    assert proposal.requires_approval is True
    assert proposal.reversible is False


def test_unknown_findings_are_manual_review_and_duplicates_are_collapsed():
    item = finding("FUTURE_UNKNOWN_CHECK")
    plan = build_fix_plan(report(item, item))
    assert plan.proposals == []
    assert len(plan.unsupported_findings) == 1


def test_indexability_change_requires_approval():
    plan = build_fix_plan(report(finding("META_NOINDEX")))
    assert plan.proposals[0].requires_approval is True


def test_canonical_conflict_fixes_require_approval():
    plan = build_fix_plan(report(
        finding("CANONICAL_MULTIPLE"),
        finding("SITEMAP_CANONICAL_MISMATCH"),
    ))
    assert len(plan.proposals) == 2
    assert all(item.requires_approval for item in plan.proposals)
    assert all(item.risk == "high" for item in plan.proposals)

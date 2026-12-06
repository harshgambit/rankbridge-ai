import json

import httpx
import pytest

from rankbridge.ai_analysis import AIConfigurationError, analyze_report_with_ai
from rankbridge.models import AuditReport, Finding


def sample_report():
    return AuditReport(
        target="https://example.com",
        pages_crawled=1,
        findings=[Finding(
            code="TITLE_MISSING", category="metadata", severity="high",
            title="Missing title", detail="The page has no title.",
            recommendation="Add a descriptive title.", url="https://example.com/",
        )],
    )


def test_ai_analysis_requires_explicit_provider_configuration(monkeypatch):
    monkeypatch.delenv("RANKBRIDGE_AI_API_KEY", raising=False)
    monkeypatch.delenv("RANKBRIDGE_AI_MODEL", raising=False)
    with pytest.raises(AIConfigurationError):
        analyze_report_with_ai(sample_report())


def test_ai_analysis_sends_bounded_evidence_and_validates_codes(monkeypatch):
    def fake_post(url, **kwargs):
        body = kwargs["json"]
        assert body["messages"][1]["content"]
        assert body["follow_redirects"] if "follow_redirects" in body else True
        content = json.dumps({
            "summary": "The page has a clear metadata gap to address.",
            "insights": [{
                "title": "Add a page title",
                "priority": "high",
                "explanation": "Search engines use titles to understand page topics.",
                "recommended_action": "Write a unique, accurate title for this page.",
                "finding_codes": ["TITLE_MISSING"],
            }],
            "limitations": ["This audit does not measure rankings."],
        })
        request = httpx.Request("POST", url)
        return httpx.Response(200, request=request, json={
            "choices": [{"message": {"content": content}}]
        })

    monkeypatch.setattr("rankbridge.ai_analysis.httpx.post", fake_post)
    result = analyze_report_with_ai(
        sample_report(), api_key="secret", model="test-model"
    )
    assert result.provider_model == "test-model"
    assert result.insights[0].finding_codes == ["TITLE_MISSING"]


def test_ai_analysis_rejects_unknown_finding_codes(monkeypatch):
    def fake_post(url, **kwargs):
        content = json.dumps({
            "summary": "There are some areas to review in this report.",
            "insights": [{
                "title": "Invented issue", "priority": "low",
                "explanation": "This claim is not in the evidence provided.",
                "recommended_action": "Review the site manually for this issue.",
                "finding_codes": ["MADE_UP"],
            }],
            "limitations": [],
        })
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"message": {"content": content}}]
        })

    monkeypatch.setattr("rankbridge.ai_analysis.httpx.post", fake_post)
    with pytest.raises(ValueError, match="absent from the audit report"):
        analyze_report_with_ai(sample_report(), api_key="secret", model="test-model")


def test_ai_endpoint_requires_https_except_localhost():
    with pytest.raises(AIConfigurationError, match="HTTPS"):
        analyze_report_with_ai(
            sample_report(), api_key="secret", model="test-model",
            endpoint="http://remote.example/api",
        )

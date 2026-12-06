import json

import httpx
import pytest

from rankbridge.wordpress_drafts import WordPressContentDraft, draft_wordpress_metadata


def sample_response(content):
    return type("Response", (), {
        "raise_for_status": lambda self: None,
        "json": lambda self: {"choices": [{"message": {"content": json.dumps(content)}}]},
    })()


def draft_payload(**overrides):
    value = {
        "proposed_title": "A factual page title",
        "proposed_excerpt": "A concise description grounded in the page content.",
        "rationale": "The new wording clarifies the page subject using existing evidence.",
        "based_on_finding_codes": ["TITLE_MISSING"],
        "limitations": ["Search snippets may be rewritten."],
    }
    value.update(overrides)
    return value


def test_wordpress_draft_requires_ai_provider_configuration(monkeypatch):
    monkeypatch.delenv("RANKBRIDGE_AI_API_KEY", raising=False)
    monkeypatch.delenv("RANKBRIDGE_AI_MODEL", raising=False)
    with pytest.raises(RuntimeError, match="RANKBRIDGE_AI_API_KEY"):
        draft_wordpress_metadata(
            title="", excerpt="", content="",
            findings=[{"code": "TITLE_MISSING"}],
        )


def test_wordpress_draft_sends_bounded_evidence_and_validates_codes(monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AI_API_KEY", "test-provider-key")
    monkeypatch.setenv("RANKBRIDGE_AI_MODEL", "test-model")
    payload = draft_payload()
    captured = {}

    def fake_post(url, **kwargs):
        captured.update(kwargs)
        return sample_response(payload)

    monkeypatch.setattr(httpx, "post", fake_post)
    result = draft_wordpress_metadata(
        title="",
        excerpt="",
        content="x" * 10_000,
        findings=[{"code": "TITLE_MISSING", "severity": "high", "title": "Missing title", "detail": "x" * 1000}],
    )
    sent = json.loads(captured["json"]["messages"][1]["content"])
    assert len(sent["page_content_text"]) == 4000
    assert len(sent["audit_findings"][0]["detail"]) == 500
    assert result.provider_model == "test-model"
    assert result.based_on_finding_codes == ["TITLE_MISSING"]


def test_wordpress_draft_rejects_invented_finding_codes(monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AI_API_KEY", "test-provider-key")
    monkeypatch.setenv("RANKBRIDGE_AI_MODEL", "test-model")
    monkeypatch.setattr(
        httpx, "post",
        lambda url, **kwargs: sample_response(draft_payload(based_on_finding_codes=["NOT_IN_AUDIT"])),
    )
    with pytest.raises(ValueError, match="absent from the audit"):
        draft_wordpress_metadata(
            title="", excerpt="", content="Page content",
            findings=[{"code": "TITLE_MISSING"}],
        )


def test_wordpress_draft_rejects_html_output_and_http_ai_endpoints(monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AI_API_KEY", "test-provider-key")
    monkeypatch.setenv("RANKBRIDGE_AI_MODEL", "test-model")
    monkeypatch.setattr(
        httpx, "post",
        lambda url, **kwargs: sample_response(draft_payload(proposed_title="<script>bad</script>")),
    )
    with pytest.raises(ValueError, match="plain text"):
        draft_wordpress_metadata(
            title="", excerpt="", content="Page content",
            findings=[{"code": "TITLE_MISSING"}],
        )
    with pytest.raises(RuntimeError, match="HTTPS"):
        draft_wordpress_metadata(
            title="", excerpt="", content="Page content",
            findings=[], endpoint="http://attacker.example/v1",
        )

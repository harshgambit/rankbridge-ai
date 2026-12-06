"""Opt-in AI drafts for WordPress metadata; never publishes or edits content."""
from __future__ import annotations

import json
import os
import re
from typing import Any

import httpx
from pydantic import BaseModel, Field, ValidationError


class WordPressContentDraft(BaseModel):
    proposed_title: str = Field(min_length=3, max_length=160)
    proposed_excerpt: str = Field(min_length=10, max_length=320)
    rationale: str = Field(min_length=10, max_length=1200)
    based_on_finding_codes: list[str] = Field(default_factory=list, max_length=8)
    limitations: list[str] = Field(default_factory=list, max_length=8)
    provider_model: str


def draft_wordpress_metadata(
    *,
    title: str,
    excerpt: str,
    content: str,
    findings: list[dict[str, Any]],
    api_key: str | None = None,
    model: str | None = None,
    endpoint: str | None = None,
    timeout: float = 30.0,
) -> WordPressContentDraft:
    """Draft a page title/excerpt from bounded content and verified audit findings."""
    key = api_key or os.getenv("RANKBRIDGE_AI_API_KEY")
    model_name = model or os.getenv("RANKBRIDGE_AI_MODEL")
    url = endpoint or os.getenv(
        "RANKBRIDGE_AI_ENDPOINT", "https://api.openai.com/v1/chat/completions"
    )
    if not key or not model_name:
        raise RuntimeError("Set RANKBRIDGE_AI_API_KEY and RANKBRIDGE_AI_MODEL to enable AI drafting.")
    if not (url.startswith("https://") or url.startswith("http://localhost")
            or url.startswith("http://127.0.0.1")):
        raise RuntimeError("AI endpoint must use HTTPS (localhost is allowed for development).")
    if not 1 <= timeout <= 90:
        raise RuntimeError("AI timeout must be between 1 and 90 seconds.")

    allowed_codes = sorted({
        item.get("code") for item in findings
        if isinstance(item, dict) and isinstance(item.get("code"), str)
    })
    evidence = {
        "current_title": title[:200],
        "current_excerpt": excerpt[:500],
        "page_content_text": content[:4000],
        "audit_findings": [
            {
                "code": item["code"],
                "severity": item.get("severity", "unknown"),
                "title": str(item.get("title", ""))[:160],
                "detail": str(item.get("detail", ""))[:500],
            }
            for item in findings[:20]
            if isinstance(item, dict) and isinstance(item.get("code"), str)
        ],
    }
    schema = {
        "type": "object",
        "properties": {
            "proposed_title": {"type": "string"},
            "proposed_excerpt": {"type": "string"},
            "rationale": {"type": "string"},
            "based_on_finding_codes": {"type": "array", "items": {"type": "string"}},
            "limitations": {"type": "array", "items": {"type": "string"}},
        },
        "required": [
            "proposed_title", "proposed_excerpt", "rationale",
            "based_on_finding_codes", "limitations",
        ],
        "additionalProperties": False,
    }
    response = httpx.post(
        url,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        json={
            "model": model_name,
            "temperature": 0.2,
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "rankbridge_wordpress_draft", "strict": True, "schema": schema
            }},
            "messages": [
                {"role": "system", "content": (
                    "You are RankBridge's cautious SEO editor. Draft only a page title and a short "
                    "excerpt from the supplied page content. Do not invent products, services, claims, "
                    "prices, certifications, locations, statistics or guarantees. Do not keyword-stuff. "
                    "Use only audit finding codes supplied as evidence. Keep the title concise and the "
                    "excerpt factual. If evidence is insufficient, preserve the current wording and "
                    "explain the limitation. Return plain text, not HTML. Never publish or apply changes."
                )},
                {"role": "user", "content": json.dumps(evidence, ensure_ascii=False)},
            ],
        },
        timeout=timeout,
        follow_redirects=False,
    )
    response.raise_for_status()
    try:
        text = response.json()["choices"][0]["message"]["content"]
        parsed = json.loads(text)
        unknown = set(parsed.get("based_on_finding_codes", [])) - set(allowed_codes)
        if unknown:
            raise ValueError("AI draft cited finding codes absent from the audit.")
        if re.search(r"<\/?[a-z][^>]*>", parsed.get("proposed_title", "") + parsed.get("proposed_excerpt", ""), re.I):
            raise ValueError("AI draft must contain plain text, not HTML.")
        return WordPressContentDraft.model_validate({**parsed, "provider_model": model_name})
    except (KeyError, IndexError, TypeError, json.JSONDecodeError, ValidationError) as exc:
        raise ValueError("AI provider returned an invalid WordPress draft.") from exc

import base64
import json
import secrets
import uuid
from contextlib import nullcontext
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.ai_analysis import AIAnalysis
from rankbridge.browser_auth import create_browser_session
from rankbridge.models import AuditReport, Finding
from rankbridge.tenancy import create_organization
from rankbridge.wordpress import save_wordpress_connection
from rankbridge.wordpress_drafts import WordPressContentDraft


ENCRYPTION_KEY = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
API_KEY = "wordpress-draft-test-api-key-at-least-24-chars"


def setup_client(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_COOKIE_SECURE", "false")
    monkeypatch.setenv("RANKBRIDGE_TOKEN_ENCRYPTION_KEY", ENCRYPTION_KEY)
    monkeypatch.setenv("RANKBRIDGE_AI_API_KEY", "test-ai-key")
    monkeypatch.setenv("RANKBRIDGE_AI_MODEL", "test-model")
    monkeypatch.setattr(api, "validate_public_url", lambda url: url)
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "wordpress-drafts.sqlite3"),
    )
    return TestClient(application)


def identity(client, subject):
    with api._connect(client.app.state.database_path) as db:
        organization_id, user_id = create_organization(
            db, name=subject, identity_provider="test-idp", external_subject=subject,
        )
        session, token = create_browser_session(
            db, user_id=user_id, organization_id=organization_id,
        )
        save_wordpress_connection(
            db, organization_id=organization_id, site_url="https://example.com",
            username="subscriber", application_password="read-only-application-password",
            wp_user_id=42, wp_user_name="Subscriber", roles=["subscriber"],
            capabilities={"read": True}, encryption_key=ENCRYPTION_KEY,
        )
    return organization_id, session, {"rb_session": token, "rb_csrf": session.csrf_token}


def add_audit(client, organization_id, audit_id="wp-draft-audit", finding_url="https://example.com/seo-basics/"):
    report = AuditReport(
        target="https://example.com/",
        pages_crawled=1,
        findings=[Finding(
            code="TITLE_MISSING", category="metadata", severity="high",
            title="Missing title", detail="This published post has no title.",
            recommendation="Add a factual title.", url=finding_url,
        )],
    )
    project_id = str(uuid.uuid4())
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            """INSERT INTO projects (id, name, base_url, created_at, organization_id)
               VALUES (?, ?, ?, ?, ?)""",
            (project_id, "WordPress project", "https://example.com/", "2026-12-01T00:00:00+00:00", organization_id),
        )
        db.execute(
            """INSERT INTO audits (id, project_id, status, created_at, finished_at, report_json)
               VALUES (?, ?, 'completed', ?, ?, ?)""",
            (audit_id, project_id, "2026-12-01T00:00:00+00:00",
             "2026-12-01T00:01:00+00:00", report.model_dump_json()),
        )


def test_wordpress_ai_draft_is_saved_and_decision_never_publishes(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(client, "wp-draft-user")
    add_audit(client, organization_id)
    calls = []

    def fake_stream(method, url, **kwargs):
        calls.append((method, url))
        assert kwargs["auth"] == ("subscriber", "read-only-application-password")
        payload = {
            "id": 7, "status": "publish",
            "link": "https://example.com/seo-basics/",
            "title": {"rendered": ""},
            "excerpt": {"rendered": "<p>Current excerpt.</p>"},
            "content": {"rendered": "<p>Existing page facts.</p>"},
        }
        response = SimpleNamespace(
            raise_for_status=lambda: None,
            iter_bytes=lambda: [json.dumps(payload).encode("utf-8")],
        )
        return nullcontext(response)

    def fake_draft(**kwargs):
        assert kwargs["title"] == ""
        assert kwargs["excerpt"] == "Current excerpt."
        assert "Existing page facts." in kwargs["content"]
        assert kwargs["findings"][0]["code"] == "TITLE_MISSING"
        return WordPressContentDraft(
            proposed_title="A factual SEO basics title",
            proposed_excerpt="A short factual summary of this published page.",
            rationale="The page needs a descriptive title and concise excerpt.",
            based_on_finding_codes=["TITLE_MISSING"],
            limitations=["The draft must be reviewed by the site owner."],
            provider_model="mock-model",
        )

    monkeypatch.setattr(httpx, "stream", fake_stream)
    monkeypatch.setattr("rankbridge.wordpress_drafts.draft_wordpress_metadata", fake_draft)
    created = client.post(
        "/v1/integrations/wordpress/drafts",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"post_id": 7, "audit_id": "wp-draft-audit"},
    )
    assert created.status_code == 201
    draft = created.json()
    assert draft["decision"] == "pending"
    assert draft["execution_status"] == "not_implemented"
    assert draft["proposed_title"] == "A factual SEO basics title"
    assert calls == [("GET", "https://example.com/wp-json/wp/v2/posts/7")]

    history = client.get("/v1/integrations/wordpress/drafts", cookies=cookies)
    assert history.status_code == 200
    assert history.json()[0]["id"] == draft["id"]

    decision = client.post(
        f"/v1/integrations/wordpress/drafts/{draft['id']}/decision",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"decision": "approved", "comment": "Reviewed manually."},
    )
    assert decision.status_code == 200
    assert decision.json()["decision"] == "approved"
    assert decision.json()["execution_status"] == "not_implemented"
    assert calls == [("GET", "https://example.com/wp-json/wp/v2/posts/7")]


def test_wordpress_ai_draft_requires_matching_audit_finding(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(client, "wp-no-matching-finding")
    add_audit(
        client, organization_id, audit_id="wp-other-page-audit",
        finding_url="https://example.com/another-page/",
    )
    post = {
        "id": 7, "status": "publish", "link": "https://example.com/seo-basics/",
        "title": {"rendered": "Title"}, "excerpt": {"rendered": "Excerpt"},
        "content": {"rendered": "Content"},
    }
    monkeypatch.setattr(
        httpx, "stream",
        lambda method, url, **kwargs: nullcontext(SimpleNamespace(
            raise_for_status=lambda: None,
            iter_bytes=lambda: [json.dumps(post).encode("utf-8")],
        )),
    )
    response = client.post(
        "/v1/integrations/wordpress/drafts",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"post_id": 7, "audit_id": "wp-other-page-audit"},
    )
    assert response.status_code == 422
    assert "no findings for this WordPress post URL" in response.json()["detail"]


def test_wordpress_draft_history_is_tenant_scoped(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    organization_a, _, cookies_a = identity(client, "wp-draft-tenant-a")
    _, _, cookies_b = identity(client, "wp-draft-tenant-b")
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            """INSERT INTO wordpress_drafts
               (id, organization_id, site_url, post_id, post_link, audit_id,
                current_title, current_excerpt, proposed_title, proposed_excerpt,
                rationale, based_on_codes_json, limitations_json, provider_model,
                decision, decision_comment, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', ?, ?)""",
            ("draft-tenant-a", organization_a, "https://example.com", 7,
             "https://example.com/post/", "audit-a", "Before", "Excerpt",
             "After", "New excerpt", "Rationale", json.dumps(["TITLE_MISSING"]),
             json.dumps([]), "mock-model", "2026-12-01T00:00:00+00:00",
             "2026-12-01T00:00:00+00:00"),
        )
    assert [item["id"] for item in client.get(
        "/v1/integrations/wordpress/drafts", cookies=cookies_a
    ).json()] == ["draft-tenant-a"]
    assert client.get("/v1/integrations/wordpress/drafts", cookies=cookies_b).json() == []


def test_wordpress_draft_requires_browser_session(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    response = client.post(
        "/v1/integrations/wordpress/drafts",
        headers={"Authorization": f"Bearer {API_KEY}"},
        json={"post_id": 7, "audit_id": "audit"},
    )
    assert response.status_code == 403


def test_wordpress_ai_draft_rejects_oversized_post_content(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(client, "wp-draft-too-large")
    add_audit(client, organization_id)
    def large_stream(method, url, **kwargs):
        response = SimpleNamespace(
            raise_for_status=lambda: None,
            iter_bytes=lambda: [b"x" * 2_000_001],
        )
        return nullcontext(response)
    monkeypatch.setattr(httpx, "stream", large_stream)
    response = client.post(
        "/v1/integrations/wordpress/drafts",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"post_id": 7, "audit_id": "wp-draft-audit"},
    )
    assert response.status_code == 413
    assert "2 MB" in response.json()["detail"]


def test_wordpress_ai_draft_requires_configured_provider(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(client, "wp-draft-no-provider")
    add_audit(client, organization_id)
    monkeypatch.delenv("RANKBRIDGE_AI_API_KEY", raising=False)
    def fake_stream(method, url, **kwargs):
        post = {
            "id": 7, "status": "publish", "link": "https://example.com/seo-basics/",
            "title": {"rendered": ""}, "excerpt": {"rendered": "Current excerpt"},
            "content": {"rendered": "Existing content"},
        }
        return nullcontext(SimpleNamespace(
            raise_for_status=lambda: None,
            iter_bytes=lambda: [json.dumps(post).encode("utf-8")],
        ))
    monkeypatch.setattr(httpx, "stream", fake_stream)
    response = client.post(
        "/v1/integrations/wordpress/drafts",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"post_id": 7, "audit_id": "wp-draft-audit"},
    )
    assert response.status_code == 503

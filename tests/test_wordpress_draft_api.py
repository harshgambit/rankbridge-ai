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
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_STAGING_HOSTS", "example.com")
    monkeypatch.setenv("RANKBRIDGE_AI_API_KEY", "test-ai-key")
    monkeypatch.setenv("RANKBRIDGE_AI_MODEL", "test-model")
    monkeypatch.setattr(api, "validate_public_url", lambda url: url)
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "wordpress-drafts.sqlite3"),
    )
    return TestClient(application)


def identity(client, subject, write_enabled=False):
    capabilities = {"read": True}
    if write_enabled:
        capabilities.update({
            "edit_posts": True, "edit_published_posts": True,
        })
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
            capabilities=capabilities, encryption_key=ENCRYPTION_KEY,
            write_enabled=write_enabled,
        )
    return organization_id, session, {"rb_session": token, "rb_csrf": session.csrf_token}


def add_audit(
    client, organization_id, audit_id="wp-draft-audit",
    finding_url="https://example.com/seo-basics/", verified_domain=True,
):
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
        if verified_domain:
            db.execute(
                """INSERT INTO domain_verifications
                   (id, project_id, organization_id, hostname, origin, verification_path,
                    token_hash, method, status, created_at, expires_at, verified_at)
                   VALUES (?, ?, ?, 'example.com', 'https://example.com',
                           '/.well-known/rankbridge-verification/test.txt',
                           'test-hash', 'https_file', 'verified', ?, ?, ?)""",
                (str(uuid.uuid4()), project_id, organization_id,
                 "2026-12-01T00:00:00+00:00",
                 "2026-12-02T00:00:00+00:00",
                 "2026-12-01T00:00:00+00:00"),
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


def test_approved_wordpress_draft_apply_and_rollback_are_explicit_and_verified(tmp_path, monkeypatch):
    # The two validation-only apply attempts now consume quota before validation.
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_WRITES_PER_HOUR", "3")
    client = setup_client(tmp_path, monkeypatch)
    rate_limit_buckets = []
    consume_rate_limit = api.consume_rate_limit

    def track_rate_limit(db, *, subject_type, subject_id, bucket, limit, window_seconds):
        rate_limit_buckets.append(bucket)
        return consume_rate_limit(
            db, subject_type=subject_type, subject_id=subject_id, bucket=bucket,
            limit=limit, window_seconds=window_seconds,
        )

    monkeypatch.setattr(api, "consume_rate_limit", track_rate_limit)
    organization_id, session, cookies = identity(
        client, "wp-write-and-rollback", write_enabled=True,
    )
    add_audit(client, organization_id)
    post_state = {
        "id": 7, "status": "publish",
        "link": "https://example.com/seo-basics/",
        "title": "Original title",
        "excerpt": "Original excerpt",
        "content": "Content remains untouched.",
    }

    def fake_stream(method, url, **kwargs):
        post = {
            "id": 7, "status": "publish", "link": post_state["link"],
            "title": {"rendered": post_state["title"]},
            "excerpt": {"rendered": post_state["excerpt"]},
            "content": {"rendered": post_state["content"]},
        }
        return nullcontext(SimpleNamespace(
            raise_for_status=lambda: None,
            iter_bytes=lambda: [json.dumps(post).encode("utf-8")],
        ))

    def fake_draft(**kwargs):
        return WordPressContentDraft(
            proposed_title="Approved factual title",
            proposed_excerpt="Approved concise excerpt.",
            rationale="The updated title is grounded in the existing page.",
            based_on_finding_codes=["TITLE_MISSING"],
            limitations=["Review search snippets after publishing."],
            provider_model="mock-model",
        )

    def fake_get(url, **kwargs):
        if url.endswith("/wp-json/wp/v2/users/me"):
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"capabilities": {
                    "edit_posts": True, "edit_published_posts": True, "read": True,
                }},
            )
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "id": 7, "author": 42, "status": "publish",
                "link": post_state["link"],
                "title": {"raw": post_state["title"]},
                "excerpt": {"raw": post_state["excerpt"]},
            },
        )

    write_calls = []
    def fake_post(url, **kwargs):
        write_calls.append(kwargs["json"])
        post_state["title"] = kwargs["json"]["title"]
        post_state["excerpt"] = kwargs["json"]["excerpt"]
        return SimpleNamespace(raise_for_status=lambda: None)

    monkeypatch.setattr(httpx, "stream", fake_stream)
    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr("rankbridge.wordpress_drafts.draft_wordpress_metadata", fake_draft)

    created = client.post(
        "/v1/integrations/wordpress/drafts",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"post_id": 7, "audit_id": "wp-draft-audit"},
    )
    assert created.status_code == 201
    draft_id = created.json()["id"]

    unapproved = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/apply",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert unapproved.status_code == 409
    assert write_calls == []

    approved = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/decision",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"decision": "approved"},
    )
    assert approved.status_code == 200

    no_confirmation = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/apply",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": False},
    )
    assert no_confirmation.status_code == 400
    assert write_calls == []

    with api._connect(client.app.state.database_path) as db:
        consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress-content-apply/hour", limit=3, window_seconds=3600,
        )
    blocked_apply = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/apply",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert blocked_apply.status_code == 429
    assert int(blocked_apply.headers["Retry-After"]) > 0
    assert write_calls == []
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "DELETE FROM api_rate_limits WHERE subject_type = 'organization' "
            "AND subject_id = ? AND bucket = 'wordpress-content-apply/hour'",
            (organization_id,),
        )

    applied = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/apply",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert applied.status_code == 200
    assert applied.json()["execution_status"] == "applied"
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM wordpress_post_locks WHERE post_id = 7"
        ).fetchone()[0] == 0
    assert post_state["title"] == "Approved factual title"
    assert post_state["excerpt"] == "Approved concise excerpt."
    assert post_state["content"] == "Content remains untouched."
    assert write_calls == [{
        "title": "Approved factual title",
        "excerpt": "Approved concise excerpt.",
    }]
    assert client.get("/v1/integrations/wordpress/drafts", cookies=cookies).json()[0]["execution_status"] == "applied"

    writes_before_blocked_rollback = len(write_calls)
    with api._connect(client.app.state.database_path) as db:
        for _ in range(3):
            consume_rate_limit(
                db, subject_type="organization", subject_id=organization_id,
                bucket="wordpress-content-rollback/hour", limit=3, window_seconds=3600,
            )
    blocked_rollback = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/rollback",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert blocked_rollback.status_code == 429
    assert int(blocked_rollback.headers["Retry-After"]) > 0
    assert len(write_calls) == writes_before_blocked_rollback
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            "DELETE FROM api_rate_limits WHERE subject_type = 'organization' "
            "AND subject_id = ? AND bucket = 'wordpress-content-rollback/hour'",
            (organization_id,),
        )

    rolled_back = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/rollback",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert rolled_back.status_code == 200
    assert rolled_back.json()["execution_status"] == "rolled_back"
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM wordpress_post_locks WHERE post_id = 7"
        ).fetchone()[0] == 0
    assert post_state["title"] == "Original title"
    assert post_state["excerpt"] == "Original excerpt"
    assert post_state["content"] == "Content remains untouched."
    assert client.get("/v1/integrations/wordpress/drafts", cookies=cookies).json()[0]["execution_status"] == "rolled_back"
    assert "wordpress-content-apply/hour" in rate_limit_buckets
    assert "wordpress-content-rollback/hour" in rate_limit_buckets


def test_wordpress_apply_is_blocked_if_post_changed_after_draft(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(
        client, "wp-write-stale", write_enabled=True,
    )
    add_audit(client, organization_id)
    monkeypatch.setattr(
        httpx, "stream",
        lambda method, url, **kwargs: nullcontext(SimpleNamespace(
            raise_for_status=lambda: None,
            iter_bytes=lambda: [json.dumps({
                "id": 7, "status": "publish", "link": "https://example.com/seo-basics/",
                "title": {"rendered": "Original title"},
                "excerpt": {"rendered": "Original excerpt"},
                "content": {"rendered": "Content"},
            }).encode("utf-8")],
        )),
    )
    monkeypatch.setattr(
        "rankbridge.wordpress_drafts.draft_wordpress_metadata",
        lambda **kwargs: WordPressContentDraft(
            proposed_title="New title", proposed_excerpt="New excerpt.",
            rationale="Grounded recommendation.", based_on_finding_codes=["TITLE_MISSING"],
            limitations=[], provider_model="mock",
        ),
    )
    created = client.post(
        "/v1/integrations/wordpress/drafts",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"post_id": 7, "audit_id": "wp-draft-audit"},
    )
    draft_id = created.json()["id"]
    client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/decision",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"decision": "approved"},
    )
    def stale_get(url, **kwargs):
        if url.endswith("/wp-json/wp/v2/users/me"):
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"capabilities": {
                    "edit_posts": True, "edit_published_posts": True, "read": True,
                }},
            )
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "id": 7, "author": 42, "status": "publish",
                "link": "https://example.com/seo-basics/",
                "title": {"raw": "Changed by editor"},
                "excerpt": {"raw": "New editor excerpt"},
            },
        )
    monkeypatch.setattr(httpx, "get", stale_get)
    writes = []
    monkeypatch.setattr(httpx, "post", lambda url, **kwargs: writes.append(kwargs))
    response = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/apply",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert response.status_code == 409
    assert writes == []


def test_wordpress_apply_requires_explicit_write_enabled_connection(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(
        client, "wp-readonly-apply-blocked", write_enabled=False,
    )
    add_audit(client, organization_id)
    monkeypatch.setattr(
        httpx, "stream",
        lambda method, url, **kwargs: nullcontext(SimpleNamespace(
            raise_for_status=lambda: None,
            iter_bytes=lambda: [json.dumps({
                "id": 7, "status": "publish", "link": "https://example.com/seo-basics/",
                "title": {"rendered": "Original title"},
                "excerpt": {"rendered": "Original excerpt"},
                "content": {"rendered": "Content"},
            }).encode("utf-8")],
        )),
    )
    monkeypatch.setattr(
        "rankbridge.wordpress_drafts.draft_wordpress_metadata",
        lambda **kwargs: WordPressContentDraft(
            proposed_title="New title", proposed_excerpt="New excerpt.",
            rationale="Grounded recommendation.", based_on_finding_codes=["TITLE_MISSING"],
            limitations=[], provider_model="mock",
        ),
    )
    created = client.post(
        "/v1/integrations/wordpress/drafts",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"post_id": 7, "audit_id": "wp-draft-audit"},
    )
    draft_id = created.json()["id"]
    client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/decision",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"decision": "approved"},
    )
    response = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/apply",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert response.status_code == 403



def test_wordpress_apply_requires_verified_project_domain(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(
        client, "wp-write-domain-unverified", write_enabled=True,
    )
    add_audit(client, organization_id, verified_domain=False)

    monkeypatch.setattr(
        httpx, "stream",
        lambda method, url, **kwargs: nullcontext(SimpleNamespace(
            raise_for_status=lambda: None,
            iter_bytes=lambda: [json.dumps({
                "id": 7, "status": "publish", "link": "https://example.com/seo-basics/",
                "title": {"rendered": "Original title"},
                "excerpt": {"rendered": "Original excerpt"},
                "content": {"rendered": "Content"},
            }).encode("utf-8")],
        )),
    )
    monkeypatch.setattr(
        "rankbridge.wordpress_drafts.draft_wordpress_metadata",
        lambda **kwargs: WordPressContentDraft(
            proposed_title="A factual SEO title",
            proposed_excerpt="A short factual excerpt for this published page.",
            rationale="The wording uses facts already present on the page.",
            based_on_finding_codes=["TITLE_MISSING"],
            limitations=[],
            provider_model="mock-model",
        ),
    )
    created = client.post(
        "/v1/integrations/wordpress/drafts",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"post_id": 7, "audit_id": "wp-draft-audit"},
    )
    assert created.status_code == 201
    draft_id = created.json()["id"]
    approved = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/decision",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"decision": "approved"},
    )
    assert approved.status_code == 200
    apply = client.post(
        f"/v1/integrations/wordpress/drafts/{draft_id}/apply",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm": True},
    )
    assert apply.status_code == 403
    assert "Verify this project's exact WordPress hostname" in apply.json()["detail"]



def test_wordpress_post_lock_resolution_is_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_LOCK_RESOLUTIONS_PER_HOUR", "1")
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(
        client, "wp-lock-manual-resolution", write_enabled=True,
    )
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            """INSERT INTO wordpress_post_locks
               (organization_id, site_url, post_id, lock_token, status,
                lease_expires_at, reason, created_at, updated_at)
               VALUES (?, 'https://example.com', 7, 'stuck-lock',
                       'needs_reconciliation', NULL, 'uncertain update',
                       '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00')""",
            (organization_id,),
        )
        db.commit()
        api.consume_rate_limit(
            db, subject_type="organization", subject_id=organization_id,
            bucket="wordpress-lock-resolution/hour", limit=1, window_seconds=3600,
        )
    blocked = client.post(
        "/v1/integrations/wordpress/posts/7/resolve-lock",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm_manual_review": True, "comment": "Inspected live post manually."},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0
    with api._connect(client.app.state.database_path) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM wordpress_post_locks WHERE post_id = 7"
        ).fetchone()[0] == 1
        db.execute(
            "DELETE FROM api_rate_limits WHERE subject_type = 'organization' "
            "AND subject_id = ? AND bucket = 'wordpress-lock-resolution/hour'",
            (organization_id,),
        )
    response = client.post(
        "/v1/integrations/wordpress/posts/7/resolve-lock",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm_manual_review": True, "comment": "Inspected live post manually."},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "resolved"
    with api._connect(client.app.state.database_path) as db:
        remaining = db.execute(
            "SELECT COUNT(*) FROM wordpress_post_locks WHERE post_id = 7"
        ).fetchone()[0]
        event = db.execute(
            """SELECT action FROM tenant_audit_events
               WHERE action = 'integration.wordpress.post_lock.manually_resolved'"""
        ).fetchone()
    assert remaining == 0
    assert event["action"] == "integration.wordpress.post_lock.manually_resolved"


def test_wordpress_draft_rate_limit_blocks_provider_calls(tmp_path, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_WORDPRESS_DRAFTS_PER_HOUR", "1")
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(client, "wp-draft-rate-limit")
    add_audit(client, organization_id)
    calls = {"wordpress": 0, "ai": 0}
    post = {
        "id": 7, "status": "publish",
        "link": "https://example.com/seo-basics/",
        "title": {"rendered": ""},
        "excerpt": {"rendered": "Current excerpt."},
        "content": {"rendered": "Existing page facts."},
    }

    def fake_stream(method, url, **kwargs):
        calls["wordpress"] += 1
        return nullcontext(SimpleNamespace(
            raise_for_status=lambda: None,
            iter_bytes=lambda: [json.dumps(post).encode("utf-8")],
        ))

    def fake_draft(**kwargs):
        calls["ai"] += 1
        return WordPressContentDraft(
            proposed_title="A factual SEO basics title",
            proposed_excerpt="A short factual summary.",
            rationale="Grounded in the existing page.",
            based_on_finding_codes=["TITLE_MISSING"],
            limitations=["Review before use."],
            provider_model="mock-model",
        )

    monkeypatch.setattr(httpx, "stream", fake_stream)
    monkeypatch.setattr("rankbridge.wordpress_drafts.draft_wordpress_metadata", fake_draft)
    request = {
        "cookies": cookies,
        "headers": {"X-CSRF-Token": session.csrf_token},
        "json": {"post_id": 7, "audit_id": "wp-draft-audit"},
    }
    first = client.post("/v1/integrations/wordpress/drafts", **request)
    assert first.status_code == 201
    assert calls == {"wordpress": 1, "ai": 1}

    second = client.post("/v1/integrations/wordpress/drafts", **request)
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0
    assert calls == {"wordpress": 1, "ai": 1}

def test_wordpress_manual_lock_resolution_requires_workspace_admin(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    organization_id, session, cookies = identity(
        client, "wp-lock-member-resolution", write_enabled=True,
    )
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            """INSERT INTO wordpress_post_locks
               (organization_id, site_url, post_id, lock_token, status,
                lease_expires_at, reason, created_at, updated_at)
               VALUES (?, 'https://example.com', 7, 'member-stuck-lock',
                       'needs_reconciliation', NULL, 'uncertain update',
                       '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00')""",
            (organization_id,),
        )
        db.execute(
            "UPDATE memberships SET role = 'member' WHERE organization_id = ? AND user_id = ?",
            (organization_id, session.user_id),
        )
    response = client.post(
        "/v1/integrations/wordpress/posts/7/resolve-lock",
        cookies=cookies,
        headers={"X-CSRF-Token": session.csrf_token},
        json={"confirm_manual_review": True, "comment": "Inspected live post manually."},
    )
    assert response.status_code == 403
    with api._connect(client.app.state.database_path) as db:
        lock = db.execute(
            """SELECT status FROM wordpress_post_locks
               WHERE organization_id = ? AND site_url = ? AND post_id = 7""",
            (organization_id, "https://example.com"),
        ).fetchone()
    assert lock["status"] == "needs_reconciliation"


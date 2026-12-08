import json
import uuid

import pytest
from fastapi.testclient import TestClient

from rankbridge import api
from rankbridge.ai_analysis import AIAnalysis, AIInsight
from rankbridge.models import AuditReport, Finding
from rankbridge.tenancy import create_organization, create_tenant_api_key


API_KEY = "ai-analysis-api-test-key-at-least-24-chars"


@pytest.fixture
def client(tmp_path):
    application = api.create_app(
        api_key=API_KEY,
        database_path=str(tmp_path / "ai-analysis-api.sqlite3"),
    )
    return TestClient(application)


def insert_audit(client, *, audit_id="audit-ai-1", organization_id=None, completed=True):
    report = AuditReport(
        target="https://example.com/",
        pages_crawled=1,
        findings=[Finding(
            code="TITLE_MISSING", category="metadata", severity="high",
            title="Missing title", detail="The page has no title.",
            recommendation="Add a unique, descriptive title.", url="https://example.com/",
        )],
    )
    project_id = str(uuid.uuid4())
    with api._connect(client.app.state.database_path) as db:
        db.execute(
            """INSERT INTO projects (id, name, base_url, created_at, organization_id)
               VALUES (?, ?, ?, ?, ?)""",
            (project_id, "AI test site", "https://example.com/", "2026-12-01T00:00:00+00:00", organization_id),
        )
        db.execute(
            """INSERT INTO audits
               (id, project_id, status, created_at, finished_at, report_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (audit_id, project_id, "completed" if completed else "queued",
             "2026-12-01T00:00:00+00:00",
             "2026-12-01T00:01:00+00:00" if completed else None,
             report.model_dump_json() if completed else None),
        )
    return report


def tenant_key(client, subject, scopes):
    with api._connect(client.app.state.database_path) as db:
        organization_id, _ = create_organization(
            db, name=subject, identity_provider="test-idp", external_subject=subject,
        )
        _, raw_key = create_tenant_api_key(
            db, organization_id=organization_id, name="test", scopes=scopes,
        )
    return organization_id, {"Authorization": f"Bearer {raw_key}"}


def sample_analysis():
    return AIAnalysis(
        summary="The audit found one high-priority metadata issue.",
        insights=[AIInsight(
            title="Add a descriptive page title",
            priority="high",
            explanation="The page has no title element in the audit evidence.",
            recommended_action="Add a unique title that accurately describes the page.",
            finding_codes=["TITLE_MISSING"],
        )],
        limitations=["This is not a ranking prediction."],
        provider_model="mock-model",
    )


def test_ai_analysis_api_requires_provider_configuration(client, monkeypatch):
    insert_audit(client)
    monkeypatch.delenv("RANKBRIDGE_AI_API_KEY", raising=False)
    monkeypatch.delenv("RANKBRIDGE_AI_MODEL", raising=False)
    response = client.post(
        "/v1/audits/audit-ai-1/analyze-ai",
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert response.status_code == 503
    assert "RANKBRIDGE_AI_API_KEY" in response.json()["detail"]


def test_ai_analysis_api_saves_and_retrieves_evidence_grounded_result(client, monkeypatch):
    insert_audit(client)
    monkeypatch.setattr(
        "rankbridge.ai_analysis.analyze_report_with_ai",
        lambda report: sample_analysis(),
    )
    headers = {"Authorization": f"Bearer {API_KEY}"}
    created = client.post("/v1/audits/audit-ai-1/analyze-ai", headers=headers)
    assert created.status_code == 201
    assert created.json()["analysis"]["insights"][0]["finding_codes"] == ["TITLE_MISSING"]

    fetched = client.get("/v1/audits/audit-ai-1/ai-analysis", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["id"] == created.json()["id"]
    assert fetched.json()["analysis"]["provider_model"] == "mock-model"


def test_ai_analysis_requires_completed_audit(client, monkeypatch):
    insert_audit(client, audit_id="audit-pending", completed=False)
    response = client.post(
        "/v1/audits/audit-pending/analyze-ai",
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert response.status_code == 409


def test_ai_analysis_requires_write_scope_and_is_tenant_scoped(client, monkeypatch):
    org_a, key_a = tenant_key(client, "ai-tenant-a", ("audits:read", "audits:write"))
    _, key_b = tenant_key(client, "ai-tenant-b", ("audits:read", "audits:write"))
    insert_audit(client, audit_id="tenant-a-audit", organization_id=org_a)
    monkeypatch.setattr(
        "rankbridge.ai_analysis.analyze_report_with_ai",
        lambda report: sample_analysis(),
    )

    assert client.post(
        "/v1/audits/tenant-a-audit/analyze-ai", headers=key_b
    ).status_code == 404
    assert client.get(
        "/v1/audits/tenant-a-audit/ai-analysis", headers=key_b
    ).status_code == 404

    _, read_only = tenant_key(client, "ai-tenant-readonly", ("audits:read",))
    assert client.post(
        "/v1/audits/tenant-a-audit/analyze-ai", headers=read_only
    ).status_code == 403


def test_ai_analysis_provider_errors_are_sanitized(client, monkeypatch):
    import httpx
    insert_audit(client)
    def fail(report):
        raise httpx.ConnectError("provider secret endpoint details")
    monkeypatch.setattr("rankbridge.ai_analysis.analyze_report_with_ai", fail)
    response = client.post(
        "/v1/audits/audit-ai-1/analyze-ai",
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert response.status_code == 502
    assert "provider secret" not in response.text


def test_ai_analysis_api_rejects_uncompleted_audit(client):
    insert_audit(client, audit_id="audit-no-report", completed=False)
    response = client.post(
        "/v1/audits/audit-no-report/analyze-ai",
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert response.status_code == 409


def test_ai_analysis_api_does_not_leak_provider_exception_details(client, monkeypatch):
    import httpx
    insert_audit(client, audit_id="audit-provider-failure")
    def fail(report):
        raise httpx.ConnectError("private endpoint token and details")
    monkeypatch.setattr("rankbridge.ai_analysis.analyze_report_with_ai", fail)
    response = client.post(
        "/v1/audits/audit-provider-failure/analyze-ai",
        headers={"Authorization": f"Bearer {API_KEY}"},
    )
    assert response.status_code == 502
    assert "private endpoint" not in response.text


def test_ai_analysis_is_rate_limited_per_organization(client, monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_AI_ANALYSES_PER_HOUR", "1")
    insert_audit(client, audit_id="audit-rate-limited")
    calls = []

    def fake_analysis(report):
        calls.append(report.target)
        return sample_analysis()

    monkeypatch.setattr(
        "rankbridge.ai_analysis.analyze_report_with_ai", fake_analysis,
    )
    headers = {"Authorization": f"Bearer {API_KEY}"}
    endpoint = "/v1/audits/audit-rate-limited/analyze-ai"

    first = client.post(endpoint, headers=headers)
    second = client.post(endpoint, headers=headers)

    assert first.status_code == 201
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) > 0
    assert calls == ["https://example.com/"]

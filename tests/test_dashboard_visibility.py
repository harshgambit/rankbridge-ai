from fastapi.testclient import TestClient

from rankbridge import api


def test_dashboard_includes_search_visibility_import_workflow(tmp_path):
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=str(tmp_path / "dashboard-visibility.sqlite3"),
    )
    client = TestClient(application)

    page = client.get("/dashboard")
    assert page.status_code == 200
    assert 'id="visibility-form"' in page.text
    assert 'id="visibility-file"' in page.text
    assert 'id="visibility-imports"' in page.text

    script = client.get("/dashboard/assets/dashboard.js")
    assert script.status_code == 200
    assert '"/v1/visibility/import"' in script.text
    assert '"/v1/visibility?limit=20"' in script.text
    assert "file.size > 1_000_000" in script.text
    assert "file.text()" in script.text
    assert "localStorage" not in script.text


def test_dashboard_exposes_partial_import_and_validation_feedback(tmp_path):
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=str(tmp_path / "dashboard-visibility-feedback.sqlite3"),
    )
    client = TestClient(application)
    page = client.get("/dashboard")
    assert 'id="visibility-list-message"' in page.text

    script = client.get("/dashboard/assets/dashboard.js").text
    assert "rows_rejected" in script
    assert "report.warnings" in script
    assert "file.size === 0" in script
    assert 'file.name.slice(0, 116) + ".csv"' in script
    assert "Array.isArray(detail)" in script
    assert 'showMessage("#visibility-list-message"' in script


def test_dashboard_includes_google_search_console_connect_and_sync_controls(tmp_path):
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=str(tmp_path / "dashboard-gsc.sqlite3"),
    )
    client = TestClient(application)
    page = client.get("/dashboard")
    assert 'id="gsc-panel"' in page.text
    assert 'id="gsc-connect-button"' in page.text
    assert 'id="gsc-property"' in page.text
    assert 'id="gsc-start-date"' in page.text
    assert 'id="gsc-end-date"' in page.text
    assert 'id="gsc-sync-form"' in page.text
    assert 'id="gsc-disconnect-button"' in page.text

    script = client.get("/dashboard/assets/dashboard.js").text
    assert '"/integrations/google-search-console/connect"' in script
    assert '"/v1/integrations/google-search-console/properties"' in script
    assert '"/v1/integrations/google-search-console/sync"' in script
    assert '"/v1/integrations/google-search-console/syncs?limit=10"' in script
    assert '$("#gsc-panel").hidden = true' in script
    assert 'select.value = ownerProperties[0].site_url' in script
    assert 'method: "DELETE"' in script


def test_dashboard_exposes_search_console_period_comparison():
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=":memory:",
    )
    client = TestClient(application)
    page = client.get("/dashboard")
    assert 'id="gsc-compare-button"' in page.text
    assert 'id="gsc-comparison"' in page.text

    script = client.get("/dashboard/assets/dashboard.js").text
    assert '"/v1/integrations/google-search-console/compare"' in script
    assert "renderGscComparison(comparison)" in script
    assert "average_position_delta" in script
    assert "ctr_delta_percentage_points" in script


def test_dashboard_renders_search_console_review_signals():
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=":memory:",
    )
    client = TestClient(application)
    script = client.get("/dashboard/assets/dashboard.js").text
    assert 'comparison.review_signals || []' in script
    assert '"Review signals"' in script
    assert "gsc-signal-severity" in script
    assert "comparison.review_signal_note" in script


def test_dashboard_exposes_opt_in_ai_analysis_controls():
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=":memory:",
    )
    client = TestClient(application)
    script = client.get("/dashboard/assets/dashboard.js").text
    assert '"/analyze-ai"' in script
    assert '"/ai-analysis"' in script
    assert "Analyze this audit with AI" in script
    assert "up to 80 audit findings" in script
    assert "renderAIAnalysis(created.analysis)" in script


def test_dashboard_includes_human_approval_remediation_workflow():
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=":memory:",
    )
    client = TestClient(application)
    script = client.get("/dashboard/assets/dashboard.js").text
    assert '"/fix-plan"' in script
    assert '"/fix-decisions"' in script
    assert "Approve for future implementation" in script
    assert "No website changes were made." in script


def test_dashboard_includes_read_only_wordpress_connection():
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=":memory:",
    )
    client = TestClient(application)
    page = client.get("/dashboard")
    assert 'id="wordpress-panel"' in page.text
    assert 'id="wordpress-connect-form"' in page.text
    assert 'id="wordpress-app-password"' in page.text
    assert 'id="wordpress-content-type"' in page.text

    script = client.get("/dashboard/assets/dashboard.js").text
    assert '"/v1/integrations/wordpress/connect"' in script
    assert '"/v1/integrations/wordpress/content?content_type="' in script
    assert '"/v1/integrations/wordpress"' in script
    assert "Read-only mode: no WordPress content writes are enabled." in script


def test_dashboard_exposes_wordpress_ai_draft_and_decision_workflow():
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=":memory:",
    )
    client = TestClient(application)
    page = client.get("/dashboard")
    assert 'id="wordpress-drafts"' in page.text
    script = client.get("/dashboard/assets/dashboard.js").text
    assert '"/v1/integrations/wordpress/drafts"' in script
    assert '"/decision"' in script
    assert "Draft SEO metadata with AI" in script
    assert "No WordPress content was changed." in script


def test_dashboard_exposes_explicit_wordpress_write_and_rollback_controls():
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=":memory:",
    )
    client = TestClient(application)
    page = client.get("/dashboard")
    assert 'id="wordpress-allow-writes"' in page.text
    script = client.get("/dashboard/assets/dashboard.js").text
    assert '"/apply"' in script
    assert '"/rollback"' in script
    assert "window.confirm(" in script
    assert "wordpressWriteEnabled" in script


def test_dashboard_uses_safe_text_rendering_primitives():
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=":memory:",
    )
    script = TestClient(application).get("/dashboard/assets/dashboard.js").text
    assert ".innerHTML" not in script
    assert "document.write(" not in script
    assert "eval(" not in script


def test_dashboard_history_exposes_audit_cancellation_action():
    application = api.create_app(
        api_key="dashboard-visibility-test-key-long-enough",
        database_path=":memory:",
    )
    script = TestClient(application).get("/dashboard/assets/dashboard.js").text
    assert '"/cancel"' in script
    assert "Cancellation requested" in script

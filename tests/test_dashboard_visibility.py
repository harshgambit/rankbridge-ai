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

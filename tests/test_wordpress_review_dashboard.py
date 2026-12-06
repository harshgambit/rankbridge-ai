from fastapi.testclient import TestClient

from rankbridge import api


def test_dashboard_renders_wordpress_draft_side_by_side_review():
    application = api.create_app(
        api_key="wordpress-review-dashboard-test-key",
        database_path=":memory:",
    )
    client = TestClient(application)

    page = client.get("/dashboard")
    assert page.status_code == 200
    script = client.get("/dashboard/assets/dashboard.js")
    assert script.status_code == 200
    assert 'node("div", "wordpress-diff-grid")' in script.text
    assert 'node("section", "wordpress-diff-column wordpress-diff-current")' in script.text
    assert 'node("section", "wordpress-diff-column wordpress-diff-proposed")' in script.text
    assert 'node("h4", "", "Current on WordPress")' in script.text
    assert 'node("h4", "", "Proposed change")' in script.text
    assert 'setAttribute("aria-label", "Current WordPress content")' in script.text
    assert 'setAttribute("aria-label", "Proposed RankBridge draft")' in script.text

    stylesheet = client.get("/dashboard/assets/dashboard.css")
    assert stylesheet.status_code == 200
    assert ".wordpress-diff-grid" in stylesheet.text
    assert "@media(max-width:640px)" in stylesheet.text

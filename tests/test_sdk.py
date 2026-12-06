from pydantic import ValidationError
import pytest

from rankbridge.audit import AuditOptions


def test_audit_options_defaults_are_bounded():
    options = AuditOptions()
    assert options.max_pages == 30
    assert options.max_depth == 2
    assert options.discover_sitemaps is True


@pytest.mark.parametrize("kwargs", [
    {"max_pages": 0}, {"max_pages": 501},
    {"max_depth": -1}, {"max_depth": 11},
    {"timeout": 0.5}, {"timeout": 61},
])
def test_audit_options_reject_unsafe_or_unbounded_values(kwargs):
    with pytest.raises(ValidationError):
        AuditOptions(**kwargs)



def test_audit_site_uses_bounded_options_and_returns_report(monkeypatch):
    from rankbridge import audit
    from rankbridge.models import AuditReport

    calls = {}

    def fake_discover(url, timeout):
        calls["discover"] = (url, timeout)
        return ["https://example.com/sitemap-page"]

    class FakeCrawler:
        def __init__(self, max_pages, max_depth, timeout):
            calls["crawler"] = (max_pages, max_depth, timeout)
            self.diagnostics = {"robots_blocked_urls": [], "redirect_responses": []}

        def crawl(self, url, seed_urls=None):
            calls["crawl"] = (url, seed_urls)
            return ([{"url": url, "status": 200, "html": "<html></html>"}], 0, [])

    expected = AuditReport(target="https://example.com", pages_crawled=0)

    def fake_build_report(*args):
        calls["report_args"] = args
        return expected

    monkeypatch.setattr(audit, "discover_sitemap", fake_discover)
    monkeypatch.setattr(audit, "SiteCrawler", FakeCrawler)
    monkeypatch.setattr(audit, "build_report", fake_build_report)

    result = audit.audit_site(
        "https://example.com",
        AuditOptions(max_pages=12, max_depth=1, timeout=8, discover_sitemaps=True),
    )

    assert result is expected
    assert calls["crawler"] == (12, 1, 8.0)
    assert calls["crawl"] == ("https://example.com", ["https://example.com/sitemap-page"])

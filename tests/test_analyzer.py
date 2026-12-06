from rankbridge.analyzer import analyze_page, build_report


def test_missing_metadata():
    page = analyze_page("https://example.com/", 200, "<html><body><h1>Hello</h1></body></html>")
    codes = {f.code for f in page.findings}
    assert "TITLE_MISSING" in codes
    assert "DESCRIPTION_MISSING" in codes


def test_valid_jsonld_and_metadata():
    html = """<html><head><title>Example</title><meta name="description" content="Summary">
    <link rel="canonical" href="https://example.com/">
    <script type="application/ld+json">{"@type":"WebSite"}</script></head>
    <body><main><h1>Example</h1><h2>About this website</h2><a href="/about">About</a><img src="/a.png" alt="A"></main></body></html>"""
    page = analyze_page("https://example.com/", 200, html)
    assert page.title == "Example"
    assert page.json_ld_blocks == 1
    assert "TITLE_MISSING" not in {f.code for f in page.findings}
    assert "CANONICAL_MISSING" not in {f.code for f in page.findings}


def test_cross_host_canonical_is_flagged_for_review():
    html = '<html><head><title>A</title><link rel="canonical" href="https://other.example/a"></head><body><main><h1>A</h1></main></body></html>'
    page = analyze_page("https://example.com/a", 200, html)
    assert "CANONICAL_CROSS_HOST" in {f.code for f in page.findings}


def test_duplicate_titles_and_descriptions_detected_site_wide():
    html = '<html><head><title>Shared title</title><meta name="description" content="Shared summary"><link rel="canonical" href="https://example.com/"></head><body><main><h1>Page</h1><a href="/">Home</a></main></body></html>'
    crawled = [
        {"url": "https://example.com/a", "status": 200, "html": html},
        {"url": "https://example.com/b", "status": 200, "html": html},
    ]
    report = build_report("https://example.com", crawled, 0, [])
    codes_by_url = {page.url: {finding.code for finding in page.findings} for page in report.pages}
    for codes in codes_by_url.values():
        assert "DUPLICATE_TITLE" in codes
        assert "DUPLICATE_DESCRIPTION" in codes


def test_unique_metadata_does_not_trigger_duplicate_findings():
    a = '<html><head><title>Page A</title><meta name="description" content="Summary A"></head><body><main><h1>A</h1></main></body></html>'
    b = '<html><head><title>Page B</title><meta name="description" content="Summary B"></head><body><main><h1>B</h1></main></body></html>'
    report = build_report("https://example.com", [
        {"url": "https://example.com/a", "status": 200, "html": a},
        {"url": "https://example.com/b", "status": 200, "html": b},
    ], 0, [])
    codes = {finding.code for finding in report.findings}
    assert "DUPLICATE_TITLE" not in codes
    assert "DUPLICATE_DESCRIPTION" not in codes


def test_x_robots_tag_noindex_is_reported():
    html = '<html><head><title>Page</title></head><body><main><h1>Page</h1></main></body></html>'
    page = analyze_page("https://example.com/private", 200, html, {"X-Robots-Tag": "noindex, nofollow"})
    finding = next(f for f in page.findings if f.code == "X_ROBOTS_NOINDEX")
    assert "noindex" in finding.detail.lower()


def test_x_robots_tag_without_noindex_is_not_flagged():
    html = '<html><head><title>Page</title></head><body><main><h1>Page</h1></main></body></html>'
    page = analyze_page("https://example.com/", 200, html, {"X-Robots-Tag": "nosnippet"})
    assert "X_ROBOTS_NOINDEX" not in {f.code for f in page.findings}


def test_page_response_headers_are_preserved():
    page = analyze_page("https://example.com/", 200, "<html></html>", {"content-type": "text/html"})
    assert page.response_headers["content-type"] == "text/html"


def test_sitemap_coverage_and_crawl_diagnostics_are_reported():
    html = '<html><head><title>Home</title><meta name="description" content="Home"></head><body><main><h1>Home</h1></main></body></html>'
    report = build_report(
        "https://example.com/",
        [{"url": "https://example.com/", "status": 200, "html": html}],
        2,
        [],
        sitemap_urls=["https://example.com/", "https://example.com/about", "https://example.com/contact"],
        diagnostics={
            "robots_blocked_urls": ["https://example.com/private"],
            "redirect_responses": [{"url": "https://example.com/old", "status": "301", "location": "/new"}],
        },
    )
    assert report.sitemap_urls_discovered == 3
    assert report.sitemap_urls_crawled == 1
    assert report.sitemap_urls_not_crawled == [
        "https://example.com/about", "https://example.com/contact"
    ]
    assert report.robots_blocked_urls == ["https://example.com/private"]
    assert report.redirect_responses[0]["status"] == "301"


def test_old_audit_json_remains_compatible():
    from rankbridge.models import AuditReport
    report = AuditReport.model_validate({
        "target": "https://example.com", "pages_crawled": 0, "pages": [], "findings": []
    })
    assert report.sitemap_urls_discovered == 0
    assert report.robots_blocked_urls == []


def test_broken_internal_link_detected_when_destination_was_crawled():
    home = '<html><head><title>Home</title></head><body><main><h1>Home</h1><a href="/missing">Missing</a></main></body></html>'
    report = build_report("https://example.com/", [
        {"url": "https://example.com/", "status": 200, "html": home},
        {"url": "https://example.com/missing", "status": 404, "html": ""},
    ], 0, [])
    finding = next(f for f in report.findings if f.code == "BROKEN_INTERNAL_LINK")
    assert finding.url == "https://example.com/"
    assert "HTTP 404" in finding.detail


def test_uncrawled_internal_link_is_not_claimed_broken():
    home = '<html><head><title>Home</title></head><body><main><h1>Home</h1><a href="/not-fetched">Link</a></main></body></html>'
    report = build_report("https://example.com/", [
        {"url": "https://example.com/", "status": 200, "html": home},
    ], 0, [])
    assert "BROKEN_INTERNAL_LINK" not in {f.code for f in report.findings}


def test_relative_canonical_is_resolved_not_marked_invalid():
    page = analyze_page(
        "https://example.com/articles/story",
        200,
        '<html><head><title>Story</title><link rel="canonical" href="../story"></head><body><main><h1>Story</h1></main></body></html>',
    )
    assert page.canonical_url == "https://example.com/story"
    assert "CANONICAL_INVALID" not in {f.code for f in page.findings}


def test_multiple_canonical_declarations_are_reported():
    page = analyze_page(
        "https://example.com/",
        200,
        '<html><head><title>Home</title><link rel="canonical" href="https://example.com/"><link rel="canonical" href="https://example.com/home"></head><body><main><h1>Home</h1></main></body></html>',
    )
    assert "CANONICAL_MULTIPLE" in {f.code for f in page.findings}


def test_noindex_in_any_robots_meta_declaration_is_detected():
    page = analyze_page(
        "https://example.com/",
        200,
        '<html><head><title>Home</title><meta name="robots" content="index,follow"><meta name="googlebot" content="noindex"></head><body><main><h1>Home</h1></main></body></html>',
    )
    assert page.noindex_detected is True
    assert "META_NOINDEX" in {f.code for f in page.findings}


def test_sitemap_canonical_mismatch_is_reported():
    html = '<html><head><title>Old URL</title><link rel="canonical" href="https://example.com/new"></head><body><main><h1>Old URL</h1></main></body></html>'
    report = build_report(
        "https://example.com/old",
        [{"url": "https://example.com/old", "status": 200, "html": html}],
        0, [],
        sitemap_urls=["https://example.com/old"],
    )
    assert "SITEMAP_CANONICAL_MISMATCH" in {f.code for f in report.findings}


def test_jsonld_schema_types_are_extracted_from_graph():
    html = """<html><head><title>Article</title>
    <script type="application/ld+json">
    {"@context":"https://schema.org","@graph":[
      {"@type":"Article","headline":"A story"},
      {"@type":["Organization","Thing"],"name":"Example"}
    ]}
    </script></head><body><main><h1>Article</h1></main></body></html>"""
    page = analyze_page("https://example.com/story", 200, html)
    assert page.json_ld_types == ["Article", "Organization", "Thing"]
    assert "JSONLD_INCOMPLETE" not in {f.code for f in page.findings}


def test_jsonld_incomplete_node_is_flagged_without_guessing_schema():
    html = """<html><head><title>Page</title>
    <script type="application/ld+json">{"name":"Example"}</script>
    </head><body><main><h1>Page</h1></main></body></html>"""
    page = analyze_page("https://example.com/", 200, html)
    finding = next(f for f in page.findings if f.code == "JSONLD_INCOMPLETE")
    assert "@context" in finding.detail
    assert "@type" in finding.detail
    assert page.json_ld_types == []


def test_jsonld_custom_context_is_not_rejected_as_invalid():
    html = """<html><head><title>Page</title>
    <script type="application/ld+json">
    {"@context":"https://example.com/vocab","@type":"CustomThing","name":"Example"}
    </script></head><body><main><h1>Page</h1></main></body></html>"""
    page = analyze_page("https://example.com/", 200, html)
    assert "JSONLD_INVALID" not in {f.code for f in page.findings}
    assert "JSONLD_CONTEXT_UNRECOGNIZED" in {f.code for f in page.findings}


def test_x_robots_tag_user_agent_specific_noindex_is_detected():
    page = analyze_page(
        "https://example.com/",
        200,
        '<html><head><title>Page</title></head><body><main><h1>Page</h1></main></body></html>',
        {"X-Robots-Tag": "googlebot: noindex, nofollow"},
    )
    assert page.noindex_detected is True
    assert "X_ROBOTS_NOINDEX" in {finding.code for finding in page.findings}


def test_robots_none_directive_is_treated_as_noindex():
    page = analyze_page(
        "https://example.com/",
        200,
        '<html><head><title>Page</title><meta name="robots" content="none"></head><body><main><h1>Page</h1></main></body></html>',
    )
    assert page.noindex_detected is True
    assert "META_NOINDEX" in {finding.code for finding in page.findings}

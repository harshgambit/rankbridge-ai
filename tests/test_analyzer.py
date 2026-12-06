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

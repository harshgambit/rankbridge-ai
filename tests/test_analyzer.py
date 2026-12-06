from rankbridge.analyzer import analyze_page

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

import json
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from .models import Finding, PageResult, AuditReport

def analyze_page(url, status, html):
    page = PageResult(url=url, status_code=status)
    found = []
    def add(code, category, severity, title, detail, recommendation):
        found.append(Finding(code=code, category=category, severity=severity, title=title,
                             detail=detail, recommendation=recommendation, url=url))
    if status != 200:
        add("HTTP_STATUS", "technical", "high", f"HTTP {status}", "Page did not return HTTP 200.",
            "Check server availability and intended redirect/status behavior.")
        page.findings = found
        return page
    soup = BeautifulSoup(html, "html.parser")
    page.title = soup.title.get_text(" ", strip=True) if soup.title else ""
    meta = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "description"})
    page.description = (meta.get("content") or "").strip() if meta else ""
    page.headings = [h.get_text(" ", strip=True) for h in soup.find_all(["h1", "h2", "h3"]) if h.get_text(strip=True)]
    host = urlparse(url).netloc
    page.internal_links = sum(1 for a in soup.select("a[href]") if urlparse(a["href"]).netloc in {"", host})
    page.images_missing_alt = sum(1 for i in soup.find_all("img") if not str(i.get("alt", "")).strip())
    if not page.title:
        add("TITLE_MISSING", "seo", "high", "Missing page title", "No title element found.", "Add a unique, accurate page title.")
    elif len(page.title) > 60:
        add("TITLE_LONG", "seo", "low", "Title may be long", f"Title has {len(page.title)} characters.", "Review for concise wording.")
    if not page.description:
        add("DESCRIPTION_MISSING", "seo", "medium", "Missing meta description", "No meta description found.", "Write a useful page-specific summary.")
    if not soup.find("link", rel="canonical"):
        add("CANONICAL_MISSING", "technical", "medium", "Canonical not detected", "No canonical link found.", "Confirm the preferred URL before adding a canonical.")
    if not soup.find("h1"):
        add("H1_MISSING", "content", "medium", "No H1 heading", "No H1 element found.", "Add a clear primary heading.")
    if page.images_missing_alt:
        add("IMAGE_ALT_MISSING", "accessibility", "low", "Images missing alt text",
            f"{page.images_missing_alt} image(s) have empty or missing alt text.", "Describe informative images; use empty alt for decorative images.")
    if page.internal_links == 0:
        add("NO_INTERNAL_LINKS", "seo", "low", "No internal links", "No same-site links detected.", "Add relevant internal navigation where useful.")
    robots = soup.find("meta", attrs={"name": lambda v: v and v.lower() in {"robots", "googlebot"}})
    if robots and "noindex" in (robots.get("content") or "").lower():
        add("META_NOINDEX", "indexability", "high", "Noindex directive", "Robots meta contains noindex.", "Verify that excluding this page from indexing is intentional.")
    blocks = soup.find_all("script", attrs={"type": "application/ld+json"})
    page.json_ld_blocks = 0
    for block in blocks:
        try:
            json.loads(block.string or block.get_text())
            page.json_ld_blocks += 1
        except (ValueError, TypeError):
            add("JSONLD_INVALID", "structured-data", "medium", "Invalid JSON-LD", "A JSON-LD block is not valid JSON.", "Fix JSON syntax and validate the schema type.")
    if not page.headings:
        add("AEO_HEADINGS_MISSING", "aeo", "medium", "No descriptive heading structure", "No H1-H3 headings found.", "Structure key topics with descriptive headings.")
    if not soup.find("main"):
        add("MAIN_LANDMARK_MISSING", "accessibility", "low", "Main landmark missing", "No main element detected.", "Use a main landmark for primary content.")
    page.findings = found
    return page

def build_report(target, crawled, skipped, notes):
    pages = [analyze_page(p["url"], p["status"], p["html"]) for p in crawled]
    return AuditReport(target=target, pages_crawled=len(pages), pages_skipped=skipped,
                       findings=[f for p in pages for f in p.findings], pages=pages, notes=notes)

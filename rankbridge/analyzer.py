import json
from collections import defaultdict
from urllib.parse import urlparse, urljoin, urldefrag
from bs4 import BeautifulSoup
from .models import Finding, PageResult, AuditReport


def analyze_page(url, status, html, response_headers=None):
    headers = {str(k).lower(): str(v) for k, v in (response_headers or {}).items()}
    page = PageResult(url=url, status_code=status, response_headers=headers)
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
    internal_urls = set()
    for anchor in soup.select("a[href]"):
        candidate = urldefrag(urljoin(url, anchor.get("href", "")))[0]
        parsed_candidate = urlparse(candidate)
        if parsed_candidate.scheme in {"http", "https"} and parsed_candidate.netloc.lower() == host.lower():
            internal_urls.add(candidate)
    page.internal_link_urls = sorted(internal_urls)
    page.internal_links = len(internal_urls)
    page.images_missing_alt = sum(1 for i in soup.find_all("img") if not str(i.get("alt", "")).strip())

    if not page.title:
        add("TITLE_MISSING", "seo", "high", "Missing page title", "No title element found.", "Add a unique, accurate page title.")
    elif len(page.title) > 60:
        add("TITLE_LONG", "seo", "low", "Title may be long", f"Title has {len(page.title)} characters.", "Review for concise wording.")
    if not page.description:
        add("DESCRIPTION_MISSING", "seo", "medium", "Missing meta description", "No meta description found.", "Write a useful page-specific summary.")

    canonical_tags = soup.find_all("link", rel=lambda value: value and "canonical" in [v.lower() for v in (value if isinstance(value, list) else value.split())])
    valid_canonicals = [tag.get("href", "").strip() for tag in canonical_tags if tag.get("href", "").strip()]
    if len(valid_canonicals) > 1:
        add("CANONICAL_MULTIPLE", "technical", "high", "Multiple canonical declarations", f"Detected {len(valid_canonicals)} canonical href values.", "Keep one intentional canonical declaration in the rendered document.")
    canonical = canonical_tags[0] if canonical_tags else None
    if not canonical or not canonical.get("href", "").strip():
        add("CANONICAL_MISSING", "technical", "medium", "Canonical not detected",
            "No canonical link with an href was detected.", "Confirm the preferred URL before adding a canonical.")
    else:
        canonical_href = canonical["href"].strip()
        resolved_canonical = urljoin(url, canonical_href)
        parsed_canonical = urlparse(resolved_canonical)
        if parsed_canonical.scheme not in {"http", "https"} or not parsed_canonical.netloc:
            add("CANONICAL_INVALID", "technical", "high", "Canonical URL is invalid",
                f"Detected canonical value: {canonical_href}", "Set a valid HTTP(S) canonical URL after confirming the preferred URL.")
        else:
            page.canonical_url = resolved_canonical
            if parsed_canonical.netloc.lower() != host.lower():
                add("CANONICAL_CROSS_HOST", "technical", "high", "Canonical points to another host",
                    f"Canonical host is {parsed_canonical.netloc}; page host is {host}.",
                    "Verify cross-domain canonical intent and ownership before changing it.")

    if not soup.find("h1"):
        add("H1_MISSING", "content", "medium", "No H1 heading", "No H1 element found.", "Add a clear primary heading.")
    if page.images_missing_alt:
        add("IMAGE_ALT_MISSING", "accessibility", "low", "Images missing alt text",
            f"{page.images_missing_alt} image(s) have empty or missing alt text.", "Describe informative images; use empty alt for decorative images.")
    if page.internal_links == 0:
        add("NO_INTERNAL_LINKS", "seo", "low", "No internal links", "No same-site links detected.", "Add relevant internal navigation where useful.")

    robots_tags = soup.find_all("meta", attrs={"name": lambda v: v and v.lower() in {"robots", "googlebot"}})
    page.meta_robots = [str(tag.get("content", "")).strip() for tag in robots_tags if tag.get("content")]
    page.x_robots_tag = headers.get("x-robots-tag", "")
    def robots_tokens(values):
        tokens = set()
        for value in values:
            for raw_token in value.replace(";", ",").replace(" ", ",").split(","):
                token = raw_token.strip().lower()
                if not token:
                    continue
                # X-Robots-Tag may prefix directives with a crawler name, e.g. "googlebot: noindex".
                if ":" in token:
                    token = token.rsplit(":", 1)[1].strip()
                tokens.add(token)
        return tokens

    meta_tokens = robots_tokens(page.meta_robots)
    header_tokens = robots_tokens([page.x_robots_tag])
    meta_noindex = bool(meta_tokens & {"noindex", "none"})
    header_noindex = bool(header_tokens & {"noindex", "none"})
    page.noindex_detected = meta_noindex or header_noindex
    if meta_noindex:
        add("META_NOINDEX", "indexability", "high", "Noindex directive",
            "Robots meta contains noindex in at least one robots/googlebot declaration.",
            "Verify that excluding this page from indexing is intentional.")
    if header_noindex:
        add("X_ROBOTS_NOINDEX", "indexability", "high", "X-Robots-Tag noindex directive",
            "Response header X-Robots-Tag: " + page.x_robots_tag,
            "Verify whether this URL should be excluded from indexing before changing the server or CDN header.")

    blocks = soup.find_all("script", attrs={"type": "application/ld+json"})
    for block in blocks:
        try:
            payload = json.loads(block.string or block.get_text())
            page.json_ld_blocks += 1
        except (ValueError, TypeError):
            add("JSONLD_INVALID", "structured-data", "medium", "Invalid JSON-LD", "A JSON-LD block is not valid JSON.", "Fix JSON syntax and validate the schema type.")
            continue

        nodes = payload if isinstance(payload, list) else [payload]
        expanded_nodes = []
        for node in nodes:
            if isinstance(node, dict) and isinstance(node.get("@graph"), list):
                inherited_context = node.get("@context")
                for item in node["@graph"]:
                    if isinstance(item, dict):
                        graph_node = dict(item)
                        if "@context" not in graph_node and inherited_context is not None:
                            graph_node["@context"] = inherited_context
                        expanded_nodes.append(graph_node)
            elif isinstance(node, dict):
                expanded_nodes.append(node)

        for node in expanded_nodes:
            raw_type = node.get("@type")
            types = raw_type if isinstance(raw_type, list) else [raw_type]
            for schema_type in types:
                if isinstance(schema_type, str) and schema_type.strip():
                    if schema_type not in page.json_ld_types:
                        page.json_ld_types.append(schema_type)

            context = node.get("@context")
            context_text = json.dumps(context).lower() if context is not None else ""
            has_schema_context = "schema.org" in context_text
            if not context or not raw_type:
                missing = []
                if not context:
                    missing.append("@context")
                if not raw_type:
                    missing.append("@type")
                add(
                    "JSONLD_INCOMPLETE", "structured-data", "medium",
                    "JSON-LD node is missing key schema properties",
                    "A parsed JSON-LD object is missing " + " and ".join(missing) + ".",
                    "Review the node against its intended Schema.org type; do not add a type that does not match the page content.",
                )
            elif not has_schema_context and isinstance(context, str) and context.startswith("http"):
                add(
                    "JSONLD_CONTEXT_UNRECOGNIZED", "structured-data", "low",
                    "JSON-LD uses a non-Schema.org context",
                    f"Detected JSON-LD context: {context}.",
                    "Confirm that the vocabulary is intentional and supported by the consumers you target.",
                )

    if not page.headings:
        add("AEO_HEADINGS_MISSING", "aeo", "medium", "No descriptive heading structure", "No H1-H3 headings found.", "Structure key topics with descriptive headings.")
    if not soup.find("main"):
        add("MAIN_LANDMARK_MISSING", "accessibility", "low", "Main landmark missing", "No main element detected.", "Use a main landmark for primary content.")

    page.findings = found
    return page


def _add_duplicate_findings(pages):
    """Attach site-wide duplicate title/description findings to affected pages."""
    for attribute, code, label, recommendation in (
        ("title", "DUPLICATE_TITLE", "Duplicate page title",
         "Write distinct titles that accurately describe each page."),
        ("description", "DUPLICATE_DESCRIPTION", "Duplicate meta description",
         "Write unique, useful descriptions for pages with different purposes."),
    ):
        groups = defaultdict(list)
        for page in pages:
            value = getattr(page, attribute).strip()
            if page.status_code == 200 and value:
                groups[value.casefold()].append(page)
        for matches in groups.values():
            if len(matches) < 2:
                continue
            urls = [item.url for item in matches]
            for page in matches:
                page.findings.append(Finding(
                    code=code, category="seo", severity="medium", title=label,
                    detail=f"Same {attribute} appears on {len(matches)} crawled pages: " + ", ".join(urls[:5]),
                    recommendation=recommendation, url=page.url,
                ))


def build_report(target, crawled, skipped, notes, sitemap_urls=None, diagnostics=None):
    pages = [analyze_page(p["url"], p["status"], p["html"], p.get("headers", {})) for p in crawled]
    _add_duplicate_findings(pages)
    status_by_url = {page.url: page.status_code for page in pages}
    for page in pages:
        for linked_url in page.internal_link_urls:
            linked_status = status_by_url.get(linked_url)
            if linked_status is not None and linked_status >= 400:
                page.findings.append(Finding(
                    code="BROKEN_INTERNAL_LINK", category="technical", severity="high",
                    title="Internal link points to an HTTP error",
                    detail=f"{linked_url} returned HTTP {linked_status} during this crawl.",
                    recommendation="Repair the destination, update the link, or remove it if obsolete.",
                    url=page.url,
                ))
    sitemap_urls = list(dict.fromkeys(sitemap_urls or []))
    sitemap_set = set(sitemap_urls)
    for page in pages:
        if page.url in sitemap_set and page.canonical_url and page.canonical_url.rstrip("/") != page.url.rstrip("/"):
            page.findings.append(Finding(
                code="SITEMAP_CANONICAL_MISMATCH", category="indexability", severity="medium",
                title="Sitemap URL differs from declared canonical",
                detail=f"Sitemap lists this URL, but the page declares {page.canonical_url} as canonical.",
                recommendation="Confirm whether the sitemap should list the canonical URL or whether the canonical declaration is intentional.",
                url=page.url,
            ))
    crawled_urls = {p.url for p in pages}
    sitemap_crawled = [url for url in sitemap_urls if url in crawled_urls]
    sitemap_not_crawled = [url for url in sitemap_urls if url not in crawled_urls]
    diagnostics = diagnostics or {}
    return AuditReport(
        target=target, pages_crawled=len(pages), pages_skipped=skipped,
        sitemap_urls_discovered=len(sitemap_urls), sitemap_urls_crawled=len(sitemap_crawled),
        sitemap_urls_not_crawled=sitemap_not_crawled,
        robots_blocked_urls=diagnostics.get("robots_blocked_urls", []),
        redirect_responses=diagnostics.get("redirect_responses", []),
        findings=[f for p in pages for f in p.findings], pages=pages, notes=notes,
    )

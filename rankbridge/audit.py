"""Stable public Python API for running website audits."""

from pydantic import BaseModel, Field

from .analyzer import build_report
from .crawler import SiteCrawler, discover_sitemap
from .models import AuditReport


class AuditOptions(BaseModel):
    """Bounded options for a public audit run."""

    max_pages: int = Field(default=30, ge=1, le=500)
    max_depth: int = Field(default=2, ge=0, le=10)
    timeout: float = Field(default=10.0, ge=1.0, le=60.0)
    discover_sitemaps: bool = True


def audit_site(
    url: str, options: AuditOptions | None = None, *, progress_callback=None,
) -> AuditReport:
    """Crawl and analyze a public website, returning a structured report.

    The function is synchronous and performs read-only HTTP requests. It never
    changes a website. Callers exposing it as a service must add job limits,
    authentication, tenant isolation and network-level egress controls.
    """
    settings = options or AuditOptions()
    if progress_callback:
        progress_callback({"stage": "discovering_sitemap", "pages_crawled": 0,
                           "pages_skipped": 0, "pages_discovered": None})
    sitemap_urls = discover_sitemap(url, timeout=settings.timeout) if settings.discover_sitemaps else []
    crawler = SiteCrawler(
        max_pages=settings.max_pages,
        max_depth=settings.max_depth,
        timeout=settings.timeout,
    )
    if progress_callback is not None:
        crawler.progress_callback = progress_callback
    pages, skipped, notes = crawler.crawl(url, seed_urls=sitemap_urls)
    notes.append(f"Seeded crawl with {len(sitemap_urls)} same-host sitemap URL(s).")
    if progress_callback:
        progress_callback({"stage": "analyzing", "pages_crawled": len(pages),
                           "pages_skipped": skipped, "pages_discovered": len(pages)})
    return build_report(url, pages, skipped, notes, sitemap_urls, crawler.diagnostics)

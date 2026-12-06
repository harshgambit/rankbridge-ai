from pydantic import BaseModel, Field


class Finding(BaseModel):
    code: str
    category: str
    severity: str
    title: str
    detail: str
    recommendation: str
    url: str


class PageResult(BaseModel):
    url: str
    status_code: int
    title: str = ""
    description: str = ""
    canonical_url: str = ""
    meta_robots: list[str] = Field(default_factory=list)
    x_robots_tag: str = ""
    noindex_detected: bool = False
    response_headers: dict[str, str] = Field(default_factory=dict)
    headings: list[str] = Field(default_factory=list)
    internal_links: int = 0
    internal_link_urls: list[str] = Field(default_factory=list)
    images_missing_alt: int = 0
    json_ld_blocks: int = 0
    json_ld_types: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)


class AuditReport(BaseModel):
    target: str
    pages_crawled: int
    pages_skipped: int = 0
    sitemap_urls_discovered: int = 0
    sitemap_urls_crawled: int = 0
    sitemap_urls_not_crawled: list[str] = Field(default_factory=list)
    robots_blocked_urls: list[str] = Field(default_factory=list)
    redirect_responses: list[dict[str, str]] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    pages: list[PageResult] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    @property
    def score(self) -> int:
        weights = {"critical": 15, "high": 8, "medium": 4, "low": 1}
        return max(0, 100 - sum(weights.get(f.severity, 0) for f in self.findings))

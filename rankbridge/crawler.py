import ipaddress
import os
import socket
import xml.etree.ElementTree as ET
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag

import httpx
from bs4 import BeautifulSoup
from urllib.robotparser import RobotFileParser

AGENT = "RankBridgeAI/0.2 (+https://github.com/harshgambit/rankbridge-ai)"
MAX_SITEMAP_BYTES = 2_000_000
MAX_SITEMAP_URLS = 500


def _egress_proxy_kwargs() -> dict[str, str]:
    """Route crawler traffic through an operator-controlled egress policy proxy.

    The proxy must enforce destination-IP checks after DNS resolution and on every
    connection. This is the deployment boundary that protects against DNS rebinding.
    """
    proxy = os.environ.get("RANKBRIDGE_EGRESS_PROXY", "").strip()
    required = os.environ.get("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "").lower() in {
        "1", "true", "yes",
    }
    if not proxy:
        if required:
            raise ValueError(
                "Crawler egress proxy is required but RANKBRIDGE_EGRESS_PROXY is unset."
            )
        return {}
    parsed = urlparse(proxy)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("RANKBRIDGE_EGRESS_PROXY must be an absolute HTTP(S) proxy URL.")
    return {"proxy": proxy}


def validate_public_url(url: str) -> str:
    """Reject malformed URLs and hosts that resolve to non-public addresses.

    Note: application-level DNS checks are defense in depth. Production deployments
    must also enforce network egress restrictions to mitigate DNS rebinding.
    """
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only absolute HTTP(S) URLs are allowed.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed.")
    host = parsed.hostname.rstrip(".")
    if host.lower() == "localhost":
        raise ValueError("Local targets are blocked.")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(
            host, parsed.port or (443 if parsed.scheme == "https" else 80)
        )}
    except socket.gaierror as exc:
        raise ValueError("Hostname could not be resolved.") from exc
    if not addresses or any(
        not ipaddress.ip_address(address.split("%")[0]).is_global
        for address in addresses
    ):
        raise ValueError("Private, reserved and non-public IP targets are blocked.")
    return url


def _read_limited(response: httpx.Response, limit: int) -> bytes:
    chunks, size = [], 0
    for chunk in response.iter_bytes():
        size += len(chunk)
        if size > limit:
            raise ValueError("Response exceeds configured size limit.")
        chunks.append(chunk)
    return b"".join(chunks)


def discover_sitemap(base_url: str, timeout: float = 10.0) -> list[str]:
    """Read sitemap locations from robots.txt and common sitemap.xml locations."""
    base_url = validate_public_url(base_url)
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    sitemap_locations = [origin + "/sitemap.xml"]
    try:
        response = httpx.get(origin + "/robots.txt", timeout=timeout,
                             headers={"User-Agent": AGENT}, follow_redirects=False, **_egress_proxy_kwargs())
        if response.status_code == 200 and len(response.content) <= 256_000:
            for line in response.text.splitlines():
                if line.lower().startswith("sitemap:"):
                    sitemap_locations.insert(0, line.split(":", 1)[1].strip())
    except (httpx.HTTPError, ValueError):
        pass

    found: list[str] = []
    visited: set[str] = set()
    pending = deque(sitemap_locations)
    while pending and len(found) < MAX_SITEMAP_URLS:
        sitemap_url = pending.popleft()
        if sitemap_url in visited:
            continue
        visited.add(sitemap_url)
        try:
            validate_public_url(sitemap_url)
            with httpx.stream("GET", sitemap_url, timeout=timeout,
                              headers={"User-Agent": AGENT}, follow_redirects=False, **_egress_proxy_kwargs()) as response:
                if response.status_code != 200:
                    continue
                payload = _read_limited(response, MAX_SITEMAP_BYTES)
            root = ET.fromstring(payload)
            is_index = root.tag.endswith("sitemapindex")
            for node in root.iter():
                if not node.tag.endswith("loc") or not node.text:
                    continue
                location = node.text.strip()
                candidate = urlparse(location)
                if candidate.scheme not in {"http", "https"} or candidate.netloc != parsed.netloc:
                    continue
                if is_index:
                    if location not in visited and len(pending) < 20:
                        pending.append(location)
                elif len(found) < MAX_SITEMAP_URLS:
                    found.append(location)
        except (httpx.HTTPError, ValueError, ET.ParseError):
            continue
    return list(dict.fromkeys(found))


class SiteCrawler:
    def __init__(self, max_pages=30, max_depth=2, timeout=10.0, max_bytes=2_000_000, progress_callback=None):
        self.max_pages = max(1, min(max_pages, 500))
        self.max_depth = max(0, min(max_depth, 10))
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.progress_callback = progress_callback
        self.diagnostics = {"robots_blocked_urls": [], "redirect_responses": []}

    def _emit_progress(self, stage, pages_crawled, pages_skipped, pages_discovered):
        if self.progress_callback:
            self.progress_callback({
                "stage": stage, "pages_crawled": pages_crawled,
                "pages_skipped": pages_skipped, "pages_discovered": pages_discovered,
            })

    def crawl(self, start_url, seed_urls=None):
        start_url = validate_public_url(start_url)
        origin = urlparse(start_url)
        robots = RobotFileParser()
        robots_url = f"{origin.scheme}://{origin.netloc}/robots.txt"
        robots_status = "unavailable"
        try:
            with httpx.stream("GET", robots_url, timeout=self.timeout,
                              headers={"User-Agent": AGENT}, follow_redirects=False, **_egress_proxy_kwargs()) as rr:
                if rr.status_code == 200:
                    robots_payload = _read_limited(rr, 256_000)
                    robots.parse(robots_payload.decode("utf-8", errors="replace").splitlines())
                    robots_status = "loaded"
                elif rr.status_code == 404:
                    robots.parse([])
                    robots_status = "not_found"
                else:
                    robots.parse([])
                    robots_status = f"http_{rr.status_code}"
        except (httpx.HTTPError, ValueError):
            robots.parse([])

        queue = deque([(start_url, 0)])
        for seed in seed_urls or []:
            try:
                validate_public_url(seed)
                if urlparse(seed).netloc == origin.netloc:
                    queue.append((seed, 0))
            except ValueError:
                continue

        seen, pages, notes, skipped = set(), [], [], 0
        self._emit_progress("crawling", 0, 0, min(self.max_pages, len(queue)))
        with httpx.Client(timeout=self.timeout, follow_redirects=False,
                          headers={"User-Agent": AGENT}, **_egress_proxy_kwargs()) as client:
            while queue and len(pages) < self.max_pages:
                url, depth = queue.popleft()
                url = urldefrag(url)[0]
                if url in seen:
                    continue
                seen.add(url)
                try:
                    validate_public_url(url)
                    if not robots.can_fetch(AGENT, url):
                        skipped += 1
                        self.diagnostics["robots_blocked_urls"].append(url)
                        continue
                    with client.stream("GET", url) as response:
                        if 300 <= response.status_code < 400:
                            skipped += 1
                            self.diagnostics["redirect_responses"].append({
                                "url": url,
                                "status": str(response.status_code),
                                "location": response.headers.get("location", ""),
                            })
                            notes.append(f"Skipped redirect response for {url}; redirects are not followed.")
                            continue
                        if response.status_code != 200:
                            pages.append({"url": url, "status": response.status_code, "html": "", "headers": dict(response.headers)})
                            continue
                        content_type = response.headers.get("content-type", "").lower()
                        if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
                            skipped += 1
                            continue
                        payload = _read_limited(response, self.max_bytes)
                        headers = dict(response.headers)
                    html = payload.decode("utf-8", errors="replace")
                    pages.append({"url": url, "status": 200, "html": html, "headers": headers})
                    if depth < self.max_depth:
                        soup = BeautifulSoup(html, "html.parser")
                        for anchor in soup.select("a[href]"):
                            candidate = urldefrag(urljoin(url, anchor["href"]))[0]
                            parsed_candidate = urlparse(candidate)
                            if (parsed_candidate.scheme in {"http", "https"}
                                and parsed_candidate.netloc == origin.netloc
                                and candidate not in seen):
                                queue.append((candidate, depth + 1))
                except (httpx.HTTPError, ValueError) as exc:
                    skipped += 1
                    notes.append(f"Skipped {url}: {exc}")
                finally:
                    self._emit_progress(
                        "crawling", len(pages), skipped,
                        min(self.max_pages, len(seen) + len(queue)),
                    )
        if robots_status != "loaded":
            notes.append(f"robots.txt rules were {robots_status}; crawler used permissive empty rules. Verify access policy manually.")
        return pages, skipped, notes

import ipaddress
import socket
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag
import httpx
from bs4 import BeautifulSoup
from urllib.robotparser import RobotFileParser

AGENT = "RankBridgeAI/0.1 (+https://github.com/harshgambit/rankbridge-ai)"

def validate_public_url(url: str) -> str:
    p = urlparse(url)
    if p.scheme not in {"http", "https"} or not p.hostname or p.username or p.password:
        raise ValueError("Only credential-free absolute HTTP(S) URLs are allowed.")
    if p.hostname.lower() == "localhost":
        raise ValueError("Local targets are blocked.")
    try:
        ips = {x[4][0] for x in socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80))}
    except socket.gaierror as exc:
        raise ValueError("Hostname could not be resolved.") from exc
    if not ips or any(not ipaddress.ip_address(x.split("%")[0]).is_global for x in ips):
        raise ValueError("Private, reserved and non-public IP targets are blocked.")
    return url

class SiteCrawler:
    def __init__(self, max_pages=30, max_depth=2, timeout=10.0, max_bytes=2_000_000):
        self.max_pages = max(1, min(max_pages, 500))
        self.max_depth = max(0, min(max_depth, 10))
        self.timeout = timeout
        self.max_bytes = max_bytes

    def crawl(self, start_url):
        start_url = validate_public_url(start_url)
        origin = urlparse(start_url)
        robots = RobotFileParser()
        robots_url = f"{origin.scheme}://{origin.netloc}/robots.txt"
        try:
            rr = httpx.get(robots_url, timeout=self.timeout, headers={"User-Agent": AGENT}, follow_redirects=False)
            robots.parse(rr.text.splitlines() if rr.status_code == 200 else [])
        except httpx.HTTPError:
            robots.parse([])
        queue = deque([(start_url, 0)])
        seen, pages, notes, skipped = set(), [], [], 0
        with httpx.Client(timeout=self.timeout, follow_redirects=False, headers={"User-Agent": AGENT}) as client:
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
                        continue
                    with client.stream("GET", url) as response:
                        if response.status_code != 200:
                            pages.append({"url": url, "status": response.status_code, "html": ""})
                            continue
                        if "text/html" not in response.headers.get("content-type", "").lower():
                            skipped += 1
                            continue
                        body, size = [], 0
                        for chunk in response.iter_bytes():
                            size += len(chunk)
                            if size > self.max_bytes:
                                raise ValueError("Response exceeds maximum size.")
                            body.append(chunk)
                        html = b"".join(body).decode("utf-8", errors="replace")
                    pages.append({"url": url, "status": 200, "html": html})
                    if depth < self.max_depth:
                        soup = BeautifulSoup(html, "html.parser")
                        for a in soup.select("a[href]"):
                            nxt = urldefrag(urljoin(url, a["href"]))[0]
                            p = urlparse(nxt)
                            if p.scheme in {"http", "https"} and p.netloc == origin.netloc and nxt not in seen:
                                queue.append((nxt, depth + 1))
                except (httpx.HTTPError, ValueError) as exc:
                    skipped += 1
                    notes.append(f"Skipped {url}: {exc}")
        return pages, skipped, notes

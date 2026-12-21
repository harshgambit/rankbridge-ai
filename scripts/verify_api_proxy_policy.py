"""Integration check for the restricted application-integration proxy."""

from __future__ import annotations

import httpx


def main() -> None:
    # Google is part of the built-in provider allowlist.
    google = httpx.get("https://accounts.google.com", timeout=10)
    if google.status_code == 403:
        raise AssertionError("built-in Google provider domain was denied")

    # GitHub is supplied by CI as an operator-configured additional host.
    try:
        custom = httpx.get("https://api.github.com/zen", timeout=10)
    except httpx.ProxyError as exc:
        raise AssertionError("operator-configured custom host was denied by Squid") from exc
    # A response (including an upstream HTTP 403) proves the HTTPS CONNECT
    # tunnel was established. Squid's denied CONNECT is raised by HTTPX as a
    # ProxyError above; do not confuse an origin policy response with an ACL
    # denial.
    if custom.status_code < 100 or custom.status_code > 599:
        raise AssertionError("operator-configured custom host returned an invalid HTTP response")

    # General public browsing belongs on the crawler listener, not the
    # application-integration listener.
    denied_by_proxy = False
    try:
        denied = httpx.get("https://example.com", timeout=5)
    except httpx.ProxyError:
        # Squid rejects HTTPS CONNECT with a proxy-level 403, which HTTPX
        # surfaces as ProxyError rather than an ordinary Response.
        denied_by_proxy = True
    else:
        denied_by_proxy = denied.status_code == 403
    if not denied_by_proxy:
        raise AssertionError("non-allowlisted application destination was not denied by Squid")

    print("Application proxy allowed provider/custom hosts and denied general public destinations.")


if __name__ == "__main__":
    main()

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
    if custom.status_code != 200:
        raise AssertionError(
            f"operator-configured custom host returned unexpected HTTP {custom.status_code}"
        )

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

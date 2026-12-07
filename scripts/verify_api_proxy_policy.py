"""Integration check for the restricted application-integration proxy."""

from __future__ import annotations

import httpx


def main() -> None:
    # Google is part of the built-in provider allowlist.
    google = httpx.get("https://accounts.google.com", timeout=10)
    if google.status_code == 403:
        raise AssertionError("built-in Google provider domain was denied")

    # GitHub is supplied by CI as an operator-configured additional host.
    custom = httpx.get("https://api.github.com", timeout=10)
    if custom.status_code == 403:
        raise AssertionError("operator-configured custom host was denied")

    # General public browsing belongs on the crawler listener, not the
    # application-integration listener.
    denied = httpx.get("https://example.com", timeout=5)
    if denied.status_code != 403:
        raise AssertionError(
            f"non-allowlisted application destination was not denied: HTTP {denied.status_code}"
        )

    print("Application proxy allowed provider/custom hosts and denied general public destinations.")


if __name__ == "__main__":
    main()

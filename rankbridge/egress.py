"""Fail-closed validation for application-wide outbound HTTP proxy settings."""

from __future__ import annotations

import os
from urllib.parse import urlsplit


_PROXY_ENV_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")


def validate_application_egress_configuration() -> None:
    """Require HTTPX/urllib proxy settings when hosted egress is mandatory.

    The crawler also passes its proxy explicitly. This guard covers other
    application traffic, including OAuth, Search Console, Bing and WordPress.
    """
    required = os.getenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    if not required:
        return

    proxy = os.getenv("RANKBRIDGE_EGRESS_PROXY", "").strip()
    parsed = urlsplit(proxy)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeError(
            "RANKBRIDGE_REQUIRE_EGRESS_PROXY is enabled, but "
            "RANKBRIDGE_EGRESS_PROXY is not a valid absolute HTTP(S) proxy URL."
        )

    missing = [
        name for name in _PROXY_ENV_VARS
        if os.getenv(name, "").strip() != proxy
    ]
    if missing:
        raise RuntimeError(
            "RANKBRIDGE_REQUIRE_EGRESS_PROXY is enabled; these environment "
            f"variables must match RANKBRIDGE_EGRESS_PROXY: {', '.join(missing)}."
        )

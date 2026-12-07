"""Fail-closed validation for application-wide outbound HTTP proxy settings."""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit


_PROXY_ENV_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
_NO_PROXY_ENV_VARS = ("NO_PROXY", "no_proxy")
_LOOPBACK_BYPASS = {"localhost", "127.0.0.1", "::1"}


def validate_https_endpoint(value: str, *, name: str = "Endpoint") -> str:
    """Validate the syntax and authority of an operator-configured HTTPS URL."""
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"{name} must be an absolute HTTPS URL with a valid port."
        ) from exc

    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or any(character.isspace() or ord(character) < 32 for character in value)
        or parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or (port is not None and port == 0)
    ):
        raise ValueError(
            f"{name} must be an absolute HTTPS URL with a hostname and no credentials or fragment."
        )

    host = parsed.hostname.rstrip(".").lower()
    if host == "localhost" or "%" in host:
        raise ValueError(f"{name} must not use a loopback or scoped address.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ValueError(f"{name} must not use a non-public IP address.")

    return value


def _validate_proxy_url(name: str, value: str) -> None:
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeError(
            f"{name} must be a valid absolute HTTP(S) proxy URL when "
            "RANKBRIDGE_REQUIRE_EGRESS_PROXY is enabled."
        )


def validate_application_egress_configuration() -> None:
    """Require crawler and HTTPX/urllib proxies when hosted egress is mandatory.

    The crawler uses RANKBRIDGE_EGRESS_PROXY explicitly. Other application
    traffic uses RANKBRIDGE_API_EGRESS_PROXY through HTTPX/urllib environment
    variables; when the API proxy is omitted, the crawler proxy is reused.
    """
    required = os.getenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    if not required:
        return

    crawler_proxy = os.getenv("RANKBRIDGE_EGRESS_PROXY", "").strip()
    if not crawler_proxy:
        raise RuntimeError(
            "RANKBRIDGE_REQUIRE_EGRESS_PROXY is enabled, but RANKBRIDGE_EGRESS_PROXY is unset."
        )
    _validate_proxy_url("RANKBRIDGE_EGRESS_PROXY", crawler_proxy)

    api_proxy = os.getenv("RANKBRIDGE_API_EGRESS_PROXY", "").strip() or crawler_proxy
    api_proxy_name = (
        "RANKBRIDGE_API_EGRESS_PROXY"
        if os.getenv("RANKBRIDGE_API_EGRESS_PROXY", "").strip()
        else "RANKBRIDGE_EGRESS_PROXY"
    )
    _validate_proxy_url(api_proxy_name, api_proxy)

    missing = [
        name for name in _PROXY_ENV_VARS
        if os.getenv(name, "").strip() != api_proxy
    ]
    if missing:
        raise RuntimeError(
            "RANKBRIDGE_REQUIRE_EGRESS_PROXY is enabled; these environment "
            f"variables must match {api_proxy_name}: {', '.join(missing)}."
        )

    unsafe_bypasses = []
    for name in _NO_PROXY_ENV_VARS:
        entries = {
            entry.strip().lower()
            for entry in os.getenv(name, "").split(",")
            if entry.strip()
        }
        if entries != _LOOPBACK_BYPASS:
            unsafe_bypasses.append(name)
    if unsafe_bypasses:
        raise RuntimeError(
            "RANKBRIDGE_REQUIRE_EGRESS_PROXY is enabled; "
            f"{', '.join(unsafe_bypasses)} must contain only localhost, 127.0.0.1 and ::1."
        )

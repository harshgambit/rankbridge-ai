"""Integration check for the Compose Squid destination ACLs."""

from __future__ import annotations

import socket
import os

import httpx


PROXY = os.environ.get("RANKBRIDGE_EGRESS_PROXY", "http://egress-proxy:3128")
EXPECTED_REBIND_IP = "172.31.250.2"

BLOCKED_DESTINATIONS = [
    "http://127.0.0.1:8000/health",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/",
    "http://172.16.0.1/",
    "http://192.168.0.1/",
    "http://100.64.0.1/",
    "http://192.0.2.1/",
    "http://198.18.0.1/",
    "http://203.0.113.1/",
    "http://224.0.0.1/",
    "http://240.0.0.1/",
    "http://[::1]/",
    "http://[fe80::1]/",
    "http://[fc00::1]/",
    "http://[2001:db8::1]/",
    "http://[ff02::1]/",
    "http://172.31.250.2:3128/",
    "http://rankbridge-rebind.invalid/",
]


def main() -> None:
    resolved = socket.gethostbyname("rankbridge-rebind.invalid")
    if resolved != EXPECTED_REBIND_IP:
        raise AssertionError(
            f"synthetic rebind hostname resolved to {resolved}, expected {EXPECTED_REBIND_IP}"
        )

    with httpx.Client(proxy=PROXY, timeout=5) as client:
        for url in BLOCKED_DESTINATIONS:
            response = client.get(url)
            if response.status_code != 403:
                raise AssertionError(
                    f"proxy did not deny {url}: received HTTP {response.status_code}"
                )

    print(f"Proxy denied all {len(BLOCKED_DESTINATIONS)} non-public destination cases.")


if __name__ == "__main__":
    main()

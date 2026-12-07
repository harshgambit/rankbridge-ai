"""Integration check for the Compose Squid destination ACLs."""

from __future__ import annotations

import os
import socket

import httpx


PROXY = os.environ.get("RANKBRIDGE_EGRESS_PROXY", "http://egress-proxy:3128")
EXPECTED_REBIND_IP = "172.31.250.2"

# Every case uses an otherwise permitted web port so a 403 proves the
# destination-address ACL (not the safe-port ACL) rejected the request.
BLOCKED_DESTINATIONS = [
    "http://127.0.0.1:80/",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1:80/",
    "http://172.16.0.1:80/",
    "http://192.168.0.1:80/",
    "http://100.64.0.1:80/",
    "http://192.0.2.1:80/",
    "http://198.18.0.1:80/",
    "http://203.0.113.1:80/",
    "http://224.0.0.1:80/",
    "http://240.0.0.1:80/",
    "http://[::1]:80/",
    "http://[fe80::1]:80/",
    "http://[fc00::1]:80/",
    "http://[2001:db8::1]:80/",
    "http://[ff02::1]:80/",
    "http://172.31.250.2:80/",
    "http://rankbridge-rebind.invalid:80/",
]


def main() -> None:
    resolved = socket.gethostbyname("rankbridge-rebind.invalid")
    if resolved != EXPECTED_REBIND_IP:
        raise AssertionError(
            f"synthetic rebind hostname resolved to {resolved}, expected {EXPECTED_REBIND_IP}"
        )

    with httpx.Client(proxy=PROXY, timeout=5) as client:
        public = client.get("https://example.com", timeout=10)
        if public.status_code != 200:
            raise AssertionError(f"crawler proxy did not allow public web access: HTTP {public.status_code}")
        for url in BLOCKED_DESTINATIONS:
            response = client.get(url)
            if response.status_code != 403:
                raise AssertionError(
                    f"proxy did not deny {url}: received HTTP {response.status_code}"
                )

    print(f"Proxy denied all {len(BLOCKED_DESTINATIONS)} non-public destination cases.")


if __name__ == "__main__":
    main()

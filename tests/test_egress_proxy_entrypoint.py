import os
import subprocess
from pathlib import Path

import pytest


ENTRYPOINT = (
    Path(__file__).resolve().parents[1]
    / "deploy"
    / "egress-proxy"
    / "entrypoint.sh"
)
DEFAULT_DOMAINS = ".google.com\n.googleapis.com\n"


def run_entrypoint(tmp_path, allowed_hosts):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for command in ("dnsmasq", "squid"):
        executable = bin_dir / command
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)

    defaults = tmp_path / "defaults.txt"
    defaults.write_text(DEFAULT_DOMAINS, encoding="utf-8")
    output = tmp_path / "allowed.txt"
    env = os.environ.copy()
    env.update({
        "PATH": str(bin_dir) + os.pathsep + env.get("PATH", ""),
        "RANKBRIDGE_API_EGRESS_ALLOWED_FILE": str(output),
        "RANKBRIDGE_API_EGRESS_ALLOWED_DEFAULT_FILE": str(defaults),
        "RANKBRIDGE_API_EGRESS_ALLOWED_HOSTS": allowed_hosts,
    })
    return subprocess.run(
        ["sh", str(ENTRYPOINT)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    ), output


def test_proxy_entrypoint_accepts_valid_dns_names_and_subdomain_prefix(tmp_path):
    result, output = run_entrypoint(
        tmp_path, ".Example.com,api.vendor.example,search.vendor.example"
    )

    assert result.returncode == 0, result.stderr
    assert output.read_text(encoding="utf-8").splitlines() == [
        ".google.com",
        ".googleapis.com",
        "example.com",
        "api.vendor.example",
        "search.vendor.example",
    ]


@pytest.mark.parametrize(
    "host",
    [
        "https://example.com",
        "*.example.com",
        "example.com/path",
        "example.com:443",
        "127.0.0.1",
        "-bad.example",
        "bad-.example",
        "a..example",
        "a" * 64 + ".example",
        ".".join(["a" * 63] * 4),
    ],
)
def test_proxy_entrypoint_rejects_malformed_or_oversized_hostnames(tmp_path, host):
    result, _ = run_entrypoint(tmp_path, host)

    assert result.returncode != 0
    assert (
        "RANKBRIDGE_API_EGRESS_ALLOWED_HOSTS" in result.stderr
        or "DNS label" in result.stderr
        or "DNS hostnames" in result.stderr
        or "hostname exceeds 253 characters" in result.stderr
    )

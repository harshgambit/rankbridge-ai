import pytest

from rankbridge.egress import validate_application_egress_configuration


PROXY = "http://egress-proxy:3128"


def clear_proxy_environment(monkeypatch):
    for name in (
        "RANKBRIDGE_REQUIRE_EGRESS_PROXY",
        "RANKBRIDGE_EGRESS_PROXY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
    ):
        monkeypatch.delenv(name, raising=False)


def configure_valid_proxy(monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "true")
    monkeypatch.setenv("RANKBRIDGE_EGRESS_PROXY", PROXY)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, PROXY)


def test_proxy_configuration_is_optional_for_local_development(monkeypatch):
    clear_proxy_environment(monkeypatch)
    validate_application_egress_configuration()


def test_required_proxy_rejects_missing_proxy_url(monkeypatch):
    clear_proxy_environment(monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "true")
    with pytest.raises(RuntimeError, match="RANKBRIDGE_EGRESS_PROXY"):
        validate_application_egress_configuration()


@pytest.mark.parametrize("name", ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"])
def test_required_proxy_rejects_missing_or_mismatched_client_setting(monkeypatch, name):
    configure_valid_proxy(monkeypatch)
    monkeypatch.delenv(name)
    with pytest.raises(RuntimeError, match=name):
        validate_application_egress_configuration()


def test_required_proxy_accepts_matching_httpx_and_urllib_settings(monkeypatch):
    configure_valid_proxy(monkeypatch)
    validate_application_egress_configuration()


@pytest.mark.parametrize("proxy", ["localhost:3128", "ftp://proxy:21", "https://"])
def test_required_proxy_rejects_invalid_proxy_urls(monkeypatch, proxy):
    configure_valid_proxy(monkeypatch)
    monkeypatch.setenv("RANKBRIDGE_EGRESS_PROXY", proxy)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, proxy)
    with pytest.raises(RuntimeError, match="valid absolute HTTP"):
        validate_application_egress_configuration()

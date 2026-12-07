import pytest

from rankbridge.egress import validate_application_egress_configuration


CRAWLER_PROXY = "http://egress-proxy:3128"
API_PROXY = "http://egress-proxy:3129"
LOOPBACK_BYPASS = "localhost,127.0.0.1,::1"


def clear_proxy_environment(monkeypatch):
    for name in (
        "RANKBRIDGE_REQUIRE_EGRESS_PROXY",
        "RANKBRIDGE_EGRESS_PROXY",
        "RANKBRIDGE_API_EGRESS_PROXY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        monkeypatch.delenv(name, raising=False)


def configure_valid_proxy(monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "true")
    monkeypatch.setenv("RANKBRIDGE_EGRESS_PROXY", CRAWLER_PROXY)
    monkeypatch.setenv("RANKBRIDGE_API_EGRESS_PROXY", API_PROXY)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, API_PROXY)
    monkeypatch.setenv("NO_PROXY", LOOPBACK_BYPASS)
    monkeypatch.setenv("no_proxy", LOOPBACK_BYPASS)


def test_proxy_configuration_is_optional_for_local_development(monkeypatch):
    clear_proxy_environment(monkeypatch)
    validate_application_egress_configuration()


def test_required_proxy_rejects_missing_crawler_proxy_url(monkeypatch):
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


def test_required_proxy_accepts_separate_crawler_and_api_proxies(monkeypatch):
    configure_valid_proxy(monkeypatch)
    validate_application_egress_configuration()


def test_api_proxy_falls_back_to_crawler_proxy_when_not_separately_configured(monkeypatch):
    configure_valid_proxy(monkeypatch)
    monkeypatch.delenv("RANKBRIDGE_API_EGRESS_PROXY")
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, CRAWLER_PROXY)
    validate_application_egress_configuration()


@pytest.mark.parametrize(
    ("name", "proxy"),
    [
        ("RANKBRIDGE_EGRESS_PROXY", "localhost:3128"),
        ("RANKBRIDGE_EGRESS_PROXY", "ftp://proxy:21"),
        ("RANKBRIDGE_API_EGRESS_PROXY", "https://"),
    ],
)
def test_required_proxy_rejects_invalid_proxy_urls(monkeypatch, name, proxy):
    configure_valid_proxy(monkeypatch)
    monkeypatch.setenv(name, proxy)
    with pytest.raises(RuntimeError, match="valid absolute HTTP"):
        validate_application_egress_configuration()


@pytest.mark.parametrize("name", ["NO_PROXY", "no_proxy"])
def test_required_proxy_rejects_non_loopback_bypass_entries(monkeypatch, name):
    configure_valid_proxy(monkeypatch)
    monkeypatch.setenv(name, "localhost,127.0.0.1,::1,egress-proxy")
    with pytest.raises(RuntimeError, match=name):
        validate_application_egress_configuration()


def test_api_startup_fails_closed_when_proxy_environment_is_incomplete(monkeypatch, tmp_path):
    import rankbridge.api as api

    configure_valid_proxy(monkeypatch)
    monkeypatch.delenv("HTTPS_PROXY")
    with pytest.raises(RuntimeError, match="HTTPS_PROXY"):
        api.create_app(database_path=str(tmp_path / "api.sqlite3"))


def test_worker_startup_fails_closed_when_proxy_environment_is_incomplete(monkeypatch):
    from rankbridge.worker import run_worker

    configure_valid_proxy(monkeypatch)
    monkeypatch.delenv("http_proxy")
    with pytest.raises(RuntimeError, match="http_proxy"):
        run_worker()

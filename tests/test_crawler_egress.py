import pytest

from rankbridge.crawler import _egress_proxy_kwargs


def test_proxy_is_optional_for_local_development(monkeypatch):
    monkeypatch.delenv("RANKBRIDGE_EGRESS_PROXY", raising=False)
    monkeypatch.delenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", raising=False)
    assert _egress_proxy_kwargs() == {}


def test_required_proxy_fails_closed_when_missing(monkeypatch):
    monkeypatch.delenv("RANKBRIDGE_EGRESS_PROXY", raising=False)
    monkeypatch.setenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "true")
    with pytest.raises(ValueError, match="proxy is required"):
        _egress_proxy_kwargs()


def test_configured_proxy_is_passed_to_httpx(monkeypatch):
    monkeypatch.setenv("RANKBRIDGE_EGRESS_PROXY", "http://egress-proxy:3128")
    assert _egress_proxy_kwargs() == {"proxy": "http://egress-proxy:3128"}


@pytest.mark.parametrize("value", ["localhost:3128", "ftp://proxy.example:21", "https://"])
def test_invalid_proxy_url_is_rejected(monkeypatch, value):
    monkeypatch.setenv("RANKBRIDGE_EGRESS_PROXY", value)
    # Match a literal substring; parentheses in HTTP(S) have regex meaning.
    with pytest.raises(ValueError, match="absolute HTTP"):
        _egress_proxy_kwargs()

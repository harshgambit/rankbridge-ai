import pytest
from rankbridge.crawler import validate_public_url


def test_rejects_non_http_scheme():
    with pytest.raises(ValueError):
        validate_public_url("file:///etc/passwd")


def test_rejects_url_credentials():
    with pytest.raises(ValueError):
        validate_public_url("https://user:secret@example.com/")


def test_rejects_missing_hostname():
    with pytest.raises(ValueError):
        validate_public_url("https:///missing-host")

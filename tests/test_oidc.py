from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from rankbridge import oidc


@pytest.fixture
def signing_keys(monkeypatch):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    class FakeJWKClient:
        def __init__(self, uri, **kwargs):
            assert uri == "https://issuer.example.test/.well-known/jwks.json"
            assert kwargs["timeout"] == 5

        def get_signing_key_from_jwt(self, token):
            return SimpleNamespace(key=public_key)

    monkeypatch.setattr(oidc, "PyJWKClient", FakeJWKClient)
    return private_key


@pytest.fixture
def config():
    return oidc.OIDCConfig(
        issuer="https://issuer.example.test/",
        audience="rankbridge-web",
        jwks_uri="https://issuer.example.test/.well-known/jwks.json",
    )


def make_token(private_key, **overrides):
    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://issuer.example.test/",
        "sub": "user-123",
        "aud": "rankbridge-web",
        "exp": now + timedelta(minutes=5),
        "iat": now,
        "nonce": "n" * 32,
        "email": "owner@example.test",
        "email_verified": True,
        "name": "Owner",
    }
    claims.update(overrides)
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-key"})


def test_valid_id_token_returns_verified_identity(signing_keys, config):
    token = make_token(signing_keys)
    identity = oidc.verify_id_token(token, config, expected_nonce="n" * 32)

    assert identity.issuer == config.issuer
    assert identity.subject == "user-123"
    assert identity.email == "owner@example.test"
    assert identity.email_verified is True
    assert identity.name == "Owner"


def test_unverified_email_is_not_marked_verified(signing_keys, config):
    token = make_token(signing_keys, email_verified=False)
    identity = oidc.verify_id_token(token, config, expected_nonce="n" * 32)
    assert identity.email == "owner@example.test"
    assert identity.email_verified is False


def test_nonce_mismatch_is_rejected(signing_keys, config):
    token = make_token(signing_keys)
    with pytest.raises(oidc.OIDCVerificationError, match="nonce"):
        oidc.verify_id_token(token, config, expected_nonce="x" * 32)


@pytest.mark.parametrize("claim,value", [
    ("iss", "https://attacker.example/"),
    ("aud", "another-client"),
    ("sub", ""),
])
def test_invalid_issuer_audience_or_subject_is_rejected(signing_keys, config, claim, value):
    token = make_token(signing_keys, **{claim: value})
    with pytest.raises(oidc.OIDCVerificationError):
        oidc.verify_id_token(token, config, expected_nonce="n" * 32)


def test_expired_token_is_rejected(signing_keys, config):
    expired = datetime.now(timezone.utc) - timedelta(minutes=10)
    token = make_token(signing_keys, exp=expired)
    with pytest.raises(oidc.OIDCVerificationError):
        oidc.verify_id_token(token, config, expected_nonce="n" * 32)


def test_multiple_audiences_require_matching_authorized_party(signing_keys, config):
    token = make_token(signing_keys, aud=["rankbridge-web", "other-client"])
    with pytest.raises(oidc.OIDCVerificationError, match="authorized-party"):
        oidc.verify_id_token(token, config, expected_nonce="n" * 32)

    token = make_token(
        signing_keys, aud=["rankbridge-web", "other-client"], azp="rankbridge-web"
    )
    identity = oidc.verify_id_token(token, config, expected_nonce="n" * 32)
    assert identity.subject == "user-123"


def test_non_rs256_algorithm_is_rejected(signing_keys, config):
    token = jwt.encode(
        {"sub": "user-123", "nonce": "n" * 32},
        key=None,
        algorithm="none",
        headers={"kid": "test-key"},
    )
    with pytest.raises(oidc.OIDCVerificationError, match="algorithm"):
        oidc.verify_id_token(token, config, expected_nonce="n" * 32)


def test_missing_nonce_or_oversized_token_is_rejected(config):
    with pytest.raises(oidc.OIDCVerificationError, match="nonce"):
        oidc.verify_id_token("abc", config, expected_nonce="short")
    with pytest.raises(oidc.OIDCVerificationError, match="size"):
        oidc.verify_id_token("x" * (oidc.MAX_ID_TOKEN_BYTES + 1), config, expected_nonce="n" * 32)


def test_invalid_clock_skew_configuration_is_rejected():
    with pytest.raises(ValueError):
        oidc.OIDCConfig(
            issuer="https://issuer.example.test/",
            audience="rankbridge-web",
            jwks_uri="https://issuer.example.test/jwks",
            leeway_seconds=301,
        )


@pytest.mark.parametrize(("issuer", "jwks_uri"), [
    ("http://issuer.example.test/", "https://issuer.example.test/jwks"),
    ("https://user@issuer.example.test/", "https://issuer.example.test/jwks"),
    ("https://issuer.example.test/", "https://127.0.0.1/jwks"),
    ("https://issuer.example.test/", "https://issuer.example.test/jwks#fragment"),
    ("https://issuer.example.test:bad/", "https://issuer.example.test/jwks"),
])
def test_oidc_config_rejects_malformed_or_non_public_endpoints(issuer, jwks_uri):
    with pytest.raises(ValueError):
        oidc.OIDCConfig(
            issuer=issuer,
            audience="rankbridge-web",
            jwks_uri=jwks_uri,
        )


def test_hosted_oidc_requires_proxy_and_public_endpoint_resolution(monkeypatch):
    proxy = "http://egress-proxy:3128"
    monkeypatch.setenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "true")
    monkeypatch.setenv("RANKBRIDGE_EGRESS_PROXY", proxy)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, proxy)
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1,::1")
    monkeypatch.setenv("no_proxy", "localhost,127.0.0.1,::1")

    def reject_private_resolution(url):
        raise ValueError("private address")

    monkeypatch.setattr("rankbridge.crawler.validate_public_url", reject_private_resolution)
    with pytest.raises(ValueError, match="private address"):
        oidc.OIDCConfig(
            issuer="https://issuer.example.test/",
            audience="rankbridge-web",
            jwks_uri="https://issuer.example.test/.well-known/jwks.json",
        )

"""Provider-neutral OIDC ID-token verification.

This module validates signed ID tokens only. It does not implement the browser
authorization-code flow, state storage, sessions, CSRF protection, or account
provisioning. Callers must generate and bind state/nonce to a one-time login
transaction before invoking this verifier.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Any

from .egress import validate_https_endpoint

try:
    import jwt
    from jwt import PyJWKClient
except ImportError as exc:  # pragma: no cover - exercised in minimal installs
    raise ImportError(
        "OIDC verification requires the optional dependency: "
        "python -m pip install 'rankbridge-ai[auth]'"
    ) from exc


MAX_ID_TOKEN_BYTES = 16_384
_ALLOWED_ALGORITHMS = ["RS256"]


@dataclass(frozen=True)
class OIDCConfig:
    issuer: str
    audience: str
    jwks_uri: str
    leeway_seconds: int = 60

    def __post_init__(self) -> None:
        if not self.issuer or not self.audience or not self.jwks_uri:
            raise ValueError("OIDC issuer, audience, and JWKS URI are required.")
        validate_https_endpoint(self.issuer, name="OIDC issuer")
        validate_https_endpoint(self.jwks_uri, name="OIDC JWKS URI")
        if os.getenv("RANKBRIDGE_REQUIRE_EGRESS_PROXY", "").strip().lower() in {"1", "true", "yes"}:
            from .crawler import validate_public_url
            from .egress import validate_application_egress_configuration

            validate_application_egress_configuration()
            validate_public_url(self.issuer)
            validate_public_url(self.jwks_uri)
        if self.leeway_seconds < 0 or self.leeway_seconds > 300:
            raise ValueError("OIDC clock-skew leeway must be between 0 and 300 seconds.")


@dataclass(frozen=True)
class OIDCIdentity:
    issuer: str
    subject: str
    email: str | None
    email_verified: bool
    name: str | None


class OIDCVerificationError(ValueError):
    """Raised when an ID token fails OIDC verification."""


def verify_id_token(
    token: str,
    config: OIDCConfig,
    *,
    expected_nonce: str,
) -> OIDCIdentity:
    """Verify an OIDC ID token against a trusted, operator-configured issuer.

    The JWKS endpoint must come from trusted deployment configuration, never
    from unverified token claims or user-controlled request parameters.
    """
    if not isinstance(token, str) or not token or len(token.encode("utf-8")) > MAX_ID_TOKEN_BYTES:
        raise OIDCVerificationError("ID token is missing or exceeds the size limit.")
    if not isinstance(expected_nonce, str) or len(expected_nonce) < 16:
        raise OIDCVerificationError("A one-time login nonce is required.")

    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") not in _ALLOWED_ALGORITHMS:
            raise OIDCVerificationError("ID token uses an unsupported signing algorithm.")
        if not isinstance(header.get("kid"), str) or not header["kid"]:
            raise OIDCVerificationError("ID token is missing a signing key identifier.")

        jwks = PyJWKClient(
            config.jwks_uri,
            cache_jwk_set=True,
            lifespan=300,
            timeout=5,
        )
        signing_key = jwks.get_signing_key_from_jwt(token).key
        claims: dict[str, Any] = jwt.decode(
            token,
            signing_key,
            algorithms=_ALLOWED_ALGORITHMS,
            audience=config.audience,
            issuer=config.issuer,
            leeway=config.leeway_seconds,
            options={
                "require": ["iss", "sub", "aud", "exp", "iat", "nonce"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
        if not isinstance(claims.get("sub"), str) or not claims["sub"].strip():
            raise OIDCVerificationError("ID token subject is invalid.")
        if claims.get("nonce") != expected_nonce:
            raise OIDCVerificationError("ID token nonce does not match the login transaction.")

        audiences = claims.get("aud")
        if isinstance(audiences, list) and len(audiences) > 1:
            if claims.get("azp") != config.audience:
                raise OIDCVerificationError("ID token authorized-party claim is invalid.")
        elif claims.get("azp") is not None and claims["azp"] != config.audience:
            raise OIDCVerificationError("ID token authorized-party claim is invalid.")

        email = claims.get("email")
        if not isinstance(email, str):
            email = None
        name = claims.get("name")
        if not isinstance(name, str):
            name = None
        return OIDCIdentity(
            issuer=config.issuer,
            subject=claims["sub"],
            email=email,
            email_verified=claims.get("email_verified") is True,
            name=name,
        )
    except OIDCVerificationError:
        raise
    except (jwt.PyJWTError, TypeError, ValueError, KeyError) as exc:
        raise OIDCVerificationError("ID token verification failed.") from exc

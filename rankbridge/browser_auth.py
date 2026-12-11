"""Short-lived browser authentication transactions and opaque sessions.

These storage primitives are deliberately provider-neutral. HTTP routes must
still enforce HTTPS, secure cookie attributes, same-origin/CSRF checks, rate
limits, and trusted OIDC configuration before exposing them publicly.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from .egress import validate_https_endpoint

TRANSACTION_TTL_SECONDS = 600
SESSION_TTL_SECONDS = 60 * 60 * 24 * 7
_TOKEN_BYTES = 32


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat()


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _pkce_challenge(verifier: str) -> str:
    import base64
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class LoginTransaction:
    state: str
    nonce: str
    code_verifier: str
    authorization_url: str


@dataclass(frozen=True)
class ConsumedLoginTransaction:
    nonce: str
    code_verifier: str


@dataclass(frozen=True)
class BrowserSession:
    session_id: str
    user_id: str
    organization_id: str
    role: str
    csrf_token: str
    expires_at: str


def initialize_browser_auth_schema(db: sqlite3.Connection) -> None:
    """Create browser auth tables without changing existing tenant records."""
    db.executescript("""
        CREATE TABLE IF NOT EXISTS oidc_login_transactions (
            state_hash TEXT PRIMARY KEY,
            nonce TEXT NOT NULL,
            code_verifier TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_oidc_transactions_expiry
            ON oidc_login_transactions(expires_at);
        CREATE TABLE IF NOT EXISTS browser_sessions (
            id TEXT PRIMARY KEY,
            token_hash TEXT NOT NULL UNIQUE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            csrf_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_browser_sessions_user
            ON browser_sessions(user_id, expires_at);
        CREATE INDEX IF NOT EXISTS idx_browser_sessions_expiry
            ON browser_sessions(expires_at);
    """)


def create_login_transaction(
    db: sqlite3.Connection,
    *,
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    scope: str = "openid email profile",
) -> LoginTransaction:
    """Create a single-use OIDC authorization request using PKCE S256."""
    validate_https_endpoint(
        authorization_endpoint, name="OIDC authorization endpoint"
    )
    validate_https_endpoint(redirect_uri, name="OIDC redirect URI")
    if not client_id.strip():
        raise ValueError("OIDC client ID is required.")
    state = secrets.token_urlsafe(_TOKEN_BYTES)
    nonce = secrets.token_urlsafe(_TOKEN_BYTES)
    verifier = secrets.token_urlsafe(48)
    now = _now()
    with db:
        db.execute(
            "DELETE FROM oidc_login_transactions WHERE expires_at <= ?",
            (_stamp(now),),
        )
        db.execute(
            """INSERT INTO oidc_login_transactions
               (state_hash, nonce, code_verifier, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (_digest(state), nonce, verifier, _stamp(now),
             _stamp(now + timedelta(seconds=TRANSACTION_TTL_SECONDS))),
        )
    params = urlencode({
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "nonce": nonce,
        "code_challenge": _pkce_challenge(verifier),
        "code_challenge_method": "S256",
    })
    separator = "&" if "?" in authorization_endpoint else "?"
    return LoginTransaction(state, nonce, verifier, authorization_endpoint + separator + params)


def consume_login_transaction(
    db: sqlite3.Connection, *, state: str
) -> ConsumedLoginTransaction | None:
    """Atomically consume state so replayed callbacks cannot reuse a transaction."""
    if not isinstance(state, str) or not state or len(state) > 512:
        return None
    now = _stamp(_now())
    # Acquire the write reservation before reading. Otherwise two callbacks can
    # both read the same state in autocommit mode before either deletes it.
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute(
            """SELECT nonce, code_verifier FROM oidc_login_transactions
               WHERE state_hash = ? AND expires_at > ?""",
            (_digest(state), now),
        ).fetchone()
        if row is None:
            db.commit()
            return None
        deleted = db.execute(
            """DELETE FROM oidc_login_transactions
               WHERE state_hash = ? AND expires_at > ?""",
            (_digest(state), now),
        )
        if deleted.rowcount != 1:
            db.rollback()
            return None
        db.commit()
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise
    return ConsumedLoginTransaction(nonce=row["nonce"], code_verifier=row["code_verifier"])


def create_browser_session(
    db: sqlite3.Connection,
    *,
    user_id: str,
    organization_id: str,
    ttl_seconds: int = SESSION_TTL_SECONDS,
) -> tuple[BrowserSession, str]:
    """Issue an opaque session token; only its SHA-256 digest is persisted."""
    if ttl_seconds < 300 or ttl_seconds > SESSION_TTL_SECONDS:
        raise ValueError("Session lifetime must be between 5 minutes and 7 days.")
    membership = db.execute(
        """SELECT role FROM memberships
           WHERE user_id = ? AND organization_id = ?""",
        (user_id, organization_id),
    ).fetchone()
    if membership is None:
        raise ValueError("User is not a member of this organization.")
    token = secrets.token_urlsafe(_TOKEN_BYTES)
    csrf = secrets.token_urlsafe(_TOKEN_BYTES)
    session_id = str(uuid.uuid4())
    now = _now()
    expires = now + timedelta(seconds=ttl_seconds)
    with db:
        db.execute(
            """INSERT INTO browser_sessions
               (id, token_hash, user_id, organization_id, csrf_hash,
                created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (session_id, _digest(token), user_id, organization_id, _digest(csrf),
             _stamp(now), _stamp(expires)),
        )
    return BrowserSession(
        session_id=session_id, user_id=user_id, organization_id=organization_id,
        role=membership["role"], csrf_token=csrf, expires_at=_stamp(expires),
    ), token


def authenticate_browser_session(
    db: sqlite3.Connection, *, token: str
) -> BrowserSession | None:
    """Resolve a live opaque session and its current organization membership."""
    if not isinstance(token, str) or not token or len(token) > 512:
        return None
    row = db.execute(
        """SELECT s.id, s.user_id, s.organization_id, s.csrf_hash, s.expires_at,
                  m.role
           FROM browser_sessions s
           JOIN memberships m ON m.user_id = s.user_id
                              AND m.organization_id = s.organization_id
           WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?""",
        (_digest(token), _stamp(_now())),
    ).fetchone()
    if row is None:
        return None
    return BrowserSession(
        session_id=row["id"], user_id=row["user_id"],
        organization_id=row["organization_id"], role=row["role"],
        csrf_token="", expires_at=row["expires_at"],
    )


def verify_session_csrf(
    db: sqlite3.Connection, *, session_id: str, csrf_token: str
) -> bool:
    if not isinstance(csrf_token, str) or not csrf_token or len(csrf_token) > 512:
        return False
    row = db.execute(
        """SELECT csrf_hash FROM browser_sessions
           WHERE id = ? AND revoked_at IS NULL AND expires_at > ?""",
        (session_id, _stamp(_now())),
    ).fetchone()
    return row is not None and hmac.compare_digest(row["csrf_hash"], _digest(csrf_token))


def revoke_browser_session(db: sqlite3.Connection, *, session_id: str) -> bool:
    with db:
        cursor = db.execute(
            """UPDATE browser_sessions SET revoked_at = ?
               WHERE id = ? AND revoked_at IS NULL""",
            (_stamp(_now()), session_id),
        )
    return cursor.rowcount == 1

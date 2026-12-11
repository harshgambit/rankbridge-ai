"""Secure Google Search Console OAuth connection primitives.

Only the read-only Search Console scope is requested. Refresh tokens are
encrypted at rest with an operator-managed AES-256-GCM key.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

GOOGLE_AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_SITES_ENDPOINT = "https://searchconsole.googleapis.com/webmasters/v3/sites"
GOOGLE_ANALYTICS_ENDPOINT = "https://searchconsole.googleapis.com/webmasters/v3/sites"
GOOGLE_SCOPE = "https://www.googleapis.com/auth/webmasters.readonly"
STATE_TTL_SECONDS = 600


@dataclass(frozen=True)
class GSCLoginTransaction:
    state: str
    code_verifier: str
    authorization_url: str


@dataclass(frozen=True)
class GSCState:
    organization_id: str
    user_id: str
    code_verifier: str


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat()


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")


def initialize_gsc_schema(db: sqlite3.Connection) -> None:
    db.executescript("""
        CREATE TABLE IF NOT EXISTS gsc_oauth_states (
            state_hash TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            code_verifier TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_gsc_oauth_states_expiry
            ON gsc_oauth_states(expires_at);
        CREATE TABLE IF NOT EXISTS gsc_connections (
            organization_id TEXT PRIMARY KEY,
            refresh_token_ciphertext BLOB NOT NULL,
            connected_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS gsc_sync_schedules (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            site_url TEXT NOT NULL,
            dimension TEXT NOT NULL CHECK(dimension IN ('query', 'page')),
            row_limit INTEGER NOT NULL CHECK(row_limit BETWEEN 1 AND 25000),
            lookback_days INTEGER NOT NULL CHECK(lookback_days BETWEEN 7 AND 90),
            frequency_hours INTEGER NOT NULL CHECK(frequency_hours BETWEEN 6 AND 168),
            enabled INTEGER NOT NULL DEFAULT 1,
            next_run_at TEXT NOT NULL,
            last_run_at TEXT,
            last_error TEXT,
            worker_id TEXT,
            lease_expires_at TEXT,
            created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(organization_id, site_url, dimension)
        );
        CREATE INDEX IF NOT EXISTS idx_gsc_sync_schedules_due
            ON gsc_sync_schedules(enabled, next_run_at);
    """)


def create_gsc_transaction(
    db: sqlite3.Connection, *, client_id: str, redirect_uri: str,
    organization_id: str, user_id: str,
) -> GSCLoginTransaction:
    if not client_id.strip() or not redirect_uri.startswith("https://"):
        raise ValueError("Google OAuth client ID and HTTPS redirect URI are required.")
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    now = _now()
    with db:
        db.execute("DELETE FROM gsc_oauth_states WHERE expires_at <= ?", (_stamp(now),))
        db.execute(
            """INSERT INTO gsc_oauth_states
               (state_hash, organization_id, user_id, code_verifier, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (_digest(state), organization_id, user_id, verifier,
             _stamp(now + timedelta(seconds=STATE_TTL_SECONDS))),
        )
    params = urlencode({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": GOOGLE_SCOPE,
        "access_type": "offline",
        "prompt": "consent",
        "include_granted_scopes": "true",
        "state": state,
        "code_challenge": _pkce_challenge(verifier),
        "code_challenge_method": "S256",
    })
    return GSCLoginTransaction(
        state=state, code_verifier=verifier,
        authorization_url=GOOGLE_AUTHORIZATION_ENDPOINT + "?" + params,
    )


def consume_gsc_transaction(
    db: sqlite3.Connection, *, state: str, organization_id: str, user_id: str,
) -> GSCState | None:
    if not isinstance(state, str) or not state or len(state) > 512:
        return None
    now = _stamp(_now())
    state_hash = _digest(state)
    # Lock before reading so concurrent callbacks cannot both consume one state.
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute(
            """SELECT organization_id, user_id, code_verifier
               FROM gsc_oauth_states WHERE state_hash = ? AND expires_at > ?""",
            (state_hash, now),
        ).fetchone()
        if (
            row is None
            or row["organization_id"] != organization_id
            or row["user_id"] != user_id
        ):
            db.commit()
            return None
        deleted = db.execute(
            """DELETE FROM gsc_oauth_states
               WHERE state_hash = ? AND organization_id = ? AND user_id = ?
                 AND expires_at > ?""",
            (state_hash, organization_id, user_id, now),
        )
        if deleted.rowcount != 1:
            db.rollback()
            return None
        db.commit()
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise
    return GSCState(row["organization_id"], row["user_id"], row["code_verifier"])


def _encryption_key(encoded_key: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(encoded_key.encode("ascii"))
    except Exception as exc:
        raise ValueError("GSC token encryption key must be URL-safe base64.") from exc
    if len(key) != 32:
        raise ValueError("GSC token encryption key must decode to exactly 32 bytes.")
    return key


def encrypt_refresh_token(refresh_token: str, encoded_key: str, organization_id: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import os

    if not refresh_token or len(refresh_token) > 8192:
        raise ValueError("Google refresh token is missing or invalid.")
    nonce = os.urandom(12)
    aad = ("rankbridge:gsc:" + organization_id).encode("utf-8")
    return nonce + AESGCM(_encryption_key(encoded_key)).encrypt(
        nonce, refresh_token.encode("utf-8"), aad
    )


def decrypt_refresh_token(ciphertext: bytes, encoded_key: str, organization_id: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not isinstance(ciphertext, bytes) or len(ciphertext) < 29:
        raise ValueError("Stored Google credential is invalid.")
    nonce, encrypted = ciphertext[:12], ciphertext[12:]
    aad = ("rankbridge:gsc:" + organization_id).encode("utf-8")
    return AESGCM(_encryption_key(encoded_key)).decrypt(nonce, encrypted, aad).decode("utf-8")


def save_gsc_connection(
    db: sqlite3.Connection, *, organization_id: str, user_id: str,
    refresh_token: str, encryption_key: str,
) -> None:
    encrypted = encrypt_refresh_token(refresh_token, encryption_key, organization_id)
    now = _stamp(_now())
    with db:
        db.execute(
            """INSERT INTO gsc_connections
               (organization_id, refresh_token_ciphertext, connected_by, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(organization_id) DO UPDATE SET
                 refresh_token_ciphertext = excluded.refresh_token_ciphertext,
                 connected_by = excluded.connected_by,
                 updated_at = excluded.updated_at""",
            (organization_id, encrypted, user_id, now, now),
        )


def get_gsc_refresh_token(
    db: sqlite3.Connection, *, organization_id: str, encryption_key: str,
) -> str | None:
    row = db.execute(
        "SELECT refresh_token_ciphertext FROM gsc_connections WHERE organization_id = ?",
        (organization_id,),
    ).fetchone()
    if row is None:
        return None
    return decrypt_refresh_token(row["refresh_token_ciphertext"], encryption_key, organization_id)


def disconnect_gsc(db: sqlite3.Connection, *, organization_id: str) -> bool:
    with db:
        cursor = db.execute(
            "DELETE FROM gsc_connections WHERE organization_id = ?", (organization_id,)
        )
    return cursor.rowcount == 1

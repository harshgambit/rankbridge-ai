"""Read-only Bing Webmaster OAuth and traffic-statistics integration."""
from __future__ import annotations

import base64
import hashlib
import math
import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


BING_AUTHORIZATION_ENDPOINT = "https://www.bing.com/webmasters/oauth/authorize"
BING_TOKEN_ENDPOINT = "https://www.bing.com/webmasters/oauth/token"
BING_API_BASE = "https://www.bing.com/webmaster/api.svc/json/"
BING_READ_SCOPE = "Webmaster.read"


@dataclass(frozen=True)
class BingOAuthTransaction:
    state: str
    authorization_url: str


def initialize_bing_schema(db: sqlite3.Connection) -> None:
    db.executescript("""
        CREATE TABLE IF NOT EXISTS bing_oauth_states (
            state_hash TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_bing_oauth_states_expiry
            ON bing_oauth_states(expires_at);
        CREATE TABLE IF NOT EXISTS bing_connections (
            organization_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
            refresh_token_ciphertext BLOB NOT NULL,
            connected_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS bing_syncs (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            site_url TEXT NOT NULL,
            start_date TEXT NOT NULL,
            end_date TEXT NOT NULL,
            report_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_bing_syncs_org_created
            ON bing_syncs(organization_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS bing_sync_schedules (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            site_url TEXT NOT NULL,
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
            UNIQUE(organization_id, site_url)
        );
        CREATE INDEX IF NOT EXISTS idx_bing_sync_schedules_due
            ON bing_sync_schedules(enabled, next_run_at);
    """)


def create_bing_transaction(
    db: sqlite3.Connection, *, client_id: str, redirect_uri: str,
    organization_id: str, user_id: str,
) -> BingOAuthTransaction:
    now = datetime.now(timezone.utc)
    state = secrets.token_urlsafe(32)
    db.execute("DELETE FROM bing_oauth_states WHERE expires_at < ?", (now.isoformat(),))
    db.execute(
        """INSERT INTO bing_oauth_states
           (state_hash, organization_id, user_id, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?)""",
        (
            hashlib.sha256(state.encode("utf-8")).hexdigest(),
            organization_id, user_id, now.isoformat(),
            (now + timedelta(minutes=10)).isoformat(),
        ),
    )
    query = urlencode({
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": BING_READ_SCOPE,
        "state": state,
    })
    return BingOAuthTransaction(state, BING_AUTHORIZATION_ENDPOINT + "?" + query)


def consume_bing_transaction(
    db: sqlite3.Connection, *, state: str,
    organization_id: str, user_id: str,
) -> bool:
    if not state or len(state) > 256:
        return False
    state_hash = hashlib.sha256(state.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute(
            """SELECT organization_id, user_id
               FROM bing_oauth_states
               WHERE state_hash = ? AND expires_at > ?""",
            (state_hash, now),
        ).fetchone()
        if (
            row is None
            or row["organization_id"] != organization_id
            or row["user_id"] != user_id
        ):
            # A callback from the wrong session must not invalidate the owner's state.
            db.commit()
            return False
        deleted = db.execute(
            """DELETE FROM bing_oauth_states
               WHERE state_hash = ? AND organization_id = ? AND user_id = ?
                 AND expires_at > ?""",
            (state_hash, organization_id, user_id, now),
        )
        if deleted.rowcount != 1:
            db.rollback()
            return False
        db.commit()
        return True
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise


def _encryption_key(encoded_key: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(encoded_key.encode("ascii"))
    except Exception as exc:
        raise ValueError("Bing token encryption key must be URL-safe base64.") from exc
    if len(key) != 32:
        raise ValueError("Bing token encryption key must decode to exactly 32 bytes.")
    return key


def encrypt_bing_refresh_token(refresh_token: str, encoded_key: str, organization_id: str) -> bytes:
    if not refresh_token or len(refresh_token) > 8192:
        raise ValueError("Bing refresh token is missing or invalid.")
    nonce = secrets.token_bytes(12)
    aad = ("rankbridge:bing:" + organization_id).encode("utf-8")
    return nonce + AESGCM(_encryption_key(encoded_key)).encrypt(
        nonce, refresh_token.encode("utf-8"), aad,
    )


def decrypt_bing_refresh_token(ciphertext: bytes, encoded_key: str, organization_id: str) -> str:
    if not isinstance(ciphertext, bytes) or len(ciphertext) < 29:
        raise ValueError("Stored Bing refresh token is invalid.")
    nonce, encrypted = ciphertext[:12], ciphertext[12:]
    aad = ("rankbridge:bing:" + organization_id).encode("utf-8")
    return AESGCM(_encryption_key(encoded_key)).decrypt(
        nonce, encrypted, aad,
    ).decode("utf-8")


def save_bing_connection(
    db: sqlite3.Connection, *, organization_id: str, user_id: str,
    refresh_token: str, encryption_key: str,
) -> None:
    encrypted = encrypt_bing_refresh_token(refresh_token, encryption_key, organization_id)
    now = datetime.now(timezone.utc).isoformat()
    db.execute(
        """INSERT INTO bing_connections
           (organization_id, refresh_token_ciphertext, connected_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(organization_id) DO UPDATE SET
             refresh_token_ciphertext = excluded.refresh_token_ciphertext,
             connected_by = excluded.connected_by,
             updated_at = excluded.updated_at""",
        (organization_id, encrypted, user_id, now, now),
    )


def get_bing_refresh_token(
    db: sqlite3.Connection, *, organization_id: str, encryption_key: str,
) -> str | None:
    row = db.execute(
        "SELECT refresh_token_ciphertext FROM bing_connections WHERE organization_id = ?",
        (organization_id,),
    ).fetchone()
    if row is None:
        return None
    return decrypt_bing_refresh_token(
        row["refresh_token_ciphertext"], encryption_key, organization_id,
    )


def disconnect_bing(db: sqlite3.Connection, *, organization_id: str) -> bool:
    cursor = db.execute(
        "DELETE FROM bing_connections WHERE organization_id = ?",
        (organization_id,),
    )
    return cursor.rowcount == 1


def exchange_bing_code(
    *, code: str, client_id: str, client_secret: str, redirect_uri: str,
) -> dict:
    response = httpx.post(
        BING_TOKEN_ENDPOINT,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
        },
        headers={"Accept": "application/json"},
        timeout=10.0,
        follow_redirects=False,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload.get("access_token"), str) or not payload["access_token"]:
        raise ValueError("Bing did not return an access token.")
    if not isinstance(payload.get("refresh_token"), str) or not payload["refresh_token"]:
        raise ValueError("Bing did not return a refresh token.")
    return payload


def refresh_bing_access_token(
    *, refresh_token: str, client_id: str, client_secret: str,
) -> str:
    response = httpx.post(
        BING_TOKEN_ENDPOINT,
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            "client_secret": client_secret,
        },
        headers={"Accept": "application/json"},
        timeout=10.0,
        follow_redirects=False,
    )
    response.raise_for_status()
    access_token = response.json().get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise ValueError("Bing did not return a refreshed access token.")
    return access_token


def get_bing_user_sites(access_token: str) -> list[dict]:
    response = httpx.get(
        BING_API_BASE + "GetUserSites",
        headers={"Authorization": "Bearer " + access_token, "Accept": "application/json"},
        timeout=10.0,
        follow_redirects=False,
    )
    response.raise_for_status()
    raw = response.json().get("d", [])
    sites = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, str):
            url = item
            label = item
        elif isinstance(item, dict):
            url = item.get("Url") or item.get("SiteUrl") or item.get("siteUrl")
            label = item.get("Name") or url
        else:
            continue
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            sites.append({"site_url": url, "name": str(label or url)})
    return sites


def _bing_date(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"/Date\((-?\d+)([+-]\d{4})?\)/", value)
    if match:
        stamp = datetime.fromtimestamp(int(match.group(1)) / 1000, timezone.utc)
        offset = match.group(2)
        if offset:
            sign = 1 if offset[0] == "+" else -1
            delta = timedelta(hours=int(offset[1:3]), minutes=int(offset[3:5]))
            stamp += sign * delta
        return stamp.date().isoformat()
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date().isoformat()
    except ValueError:
        return None


def get_bing_rank_traffic_stats(access_token: str, site_url: str) -> list[dict]:
    response = httpx.get(
        BING_API_BASE + "GetRankAndTrafficStats",
        params={"siteUrl": site_url},
        headers={"Authorization": "Bearer " + access_token, "Accept": "application/json"},
        timeout=15.0,
        follow_redirects=False,
    )
    response.raise_for_status()
    raw = response.json().get("d", [])
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def build_bing_traffic_report(
    *, site_url: str, start_date: str, end_date: str, stats: list[dict],
) -> dict:
    rows = []
    clicks_total = impressions_total = 0.0
    for item in stats:
        day = _bing_date(item.get("Date"))
        if day is None or not start_date <= day <= end_date:
            continue
        try:
            clicks = float(item.get("Clicks", 0))
            impressions = float(item.get("Impressions", 0))
        except (TypeError, ValueError):
            continue
        if not all(math.isfinite(value) and value >= 0 for value in (clicks, impressions)):
            continue
        rows.append({"date": day, "clicks": clicks, "impressions": impressions})
        clicks_total += clicks
        impressions_total += impressions
    rows.sort(key=lambda row: row["date"])
    return {
        "source": "Bing Webmaster GetRankAndTrafficStats",
        "site_url": site_url,
        "start_date": start_date,
        "end_date": end_date,
        "rows_returned": len(rows),
        "clicks": clicks_total,
        "impressions": impressions_total,
        "ctr": clicks_total / impressions_total if impressions_total else 0.0,
        "rows": rows,
    }

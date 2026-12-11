import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from urllib.parse import parse_qs, urlparse

import pytest

from rankbridge.browser_auth import (
    authenticate_browser_session,
    consume_login_transaction,
    create_browser_session,
    create_login_transaction,
    initialize_browser_auth_schema,
    revoke_browser_session,
    verify_session_csrf,
)
from rankbridge.tenancy import create_organization, initialize_tenant_schema


@pytest.fixture
def db(tmp_path):
    connection = sqlite3.connect(tmp_path / "browser-auth.sqlite3")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("""
        CREATE TABLE projects (
            id TEXT PRIMARY KEY, name TEXT NOT NULL,
            base_url TEXT NOT NULL, created_at TEXT NOT NULL
        )
    """)
    initialize_tenant_schema(connection)
    initialize_browser_auth_schema(connection)
    yield connection
    connection.close()


def identity(db):
    organization_id, user_id = create_organization(
        db, name="Example Org", identity_provider="oidc-test",
        external_subject="subject-123", email="owner@example.test",
    )
    return organization_id, user_id


def test_login_transaction_uses_state_nonce_and_pkce_s256(db):
    transaction = create_login_transaction(
        db,
        authorization_endpoint="https://issuer.example.test/authorize",
        client_id="rankbridge",
        redirect_uri="https://app.example.test/auth/callback",
    )
    query = parse_qs(urlparse(transaction.authorization_url).query)
    assert query["response_type"] == ["code"]
    assert query["client_id"] == ["rankbridge"]
    assert query["state"] == [transaction.state]
    assert query["nonce"] == [transaction.nonce]
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"] != [transaction.code_verifier]
    assert len(transaction.code_verifier) >= 43


def test_login_transaction_state_is_hashed_and_single_use(db):
    transaction = create_login_transaction(
        db,
        authorization_endpoint="https://issuer.example.test/authorize",
        client_id="rankbridge",
        redirect_uri="https://app.example.test/auth/callback",
    )
    stored = db.execute("SELECT state_hash FROM oidc_login_transactions").fetchone()
    assert transaction.state not in stored["state_hash"]
    consumed = consume_login_transaction(db, state=transaction.state)
    assert consumed.nonce == transaction.nonce
    assert consumed.code_verifier == transaction.code_verifier
    assert consume_login_transaction(db, state=transaction.state) is None


def test_login_transaction_rejects_insecure_urls_and_missing_client(db):
    with pytest.raises(ValueError, match="HTTPS"):
        create_login_transaction(
            db, authorization_endpoint="http://issuer.test/auth",
            client_id="rankbridge", redirect_uri="https://app.test/callback",
        )
    with pytest.raises(ValueError):
        create_login_transaction(
            db, authorization_endpoint="https://issuer.test/auth",
            client_id="", redirect_uri="https://app.test/callback",
        )


def test_unknown_or_malformed_state_is_rejected(db):
    assert consume_login_transaction(db, state="not-a-valid-state") is None
    assert consume_login_transaction(db, state="x" * 513) is None


def test_browser_session_stores_only_token_hash_and_checks_membership(db):
    organization_id, user_id = identity(db)
    session, token = create_browser_session(
        db, user_id=user_id, organization_id=organization_id,
    )
    row = db.execute(
        "SELECT token_hash FROM browser_sessions WHERE id=?", (session.session_id,)
    ).fetchone()
    assert token not in row["token_hash"]
    assert authenticate_browser_session(db, token=token).user_id == user_id
    assert authenticate_browser_session(db, token="invalid") is None
    assert verify_session_csrf(
        db, session_id=session.session_id, csrf_token=session.csrf_token,
    )
    assert not verify_session_csrf(
        db, session_id=session.session_id, csrf_token="wrong-token",
    )


def test_session_cannot_be_created_without_membership_or_excessive_lifetime(db):
    organization_id, user_id = identity(db)
    with pytest.raises(ValueError, match="member"):
        create_browser_session(db, user_id=user_id, organization_id="not-an-org")
    with pytest.raises(ValueError, match="lifetime"):
        create_browser_session(
            db, user_id=user_id, organization_id=organization_id, ttl_seconds=999999,
        )


def test_revoked_session_cannot_authenticate_or_pass_csrf(db):
    organization_id, user_id = identity(db)
    session, token = create_browser_session(
        db, user_id=user_id, organization_id=organization_id,
    )
    assert revoke_browser_session(db, session_id=session.session_id)
    assert not revoke_browser_session(db, session_id=session.session_id)
    assert authenticate_browser_session(db, token=token) is None
    assert not verify_session_csrf(
        db, session_id=session.session_id, csrf_token=session.csrf_token,
    )


@pytest.mark.parametrize(("authorization_endpoint", "redirect_uri"), [
    ("https://user@issuer.example.test/auth", "https://app.example.test/callback"),
    ("https://issuer.example.test/auth", "https://user@app.example.test/callback"),
    ("https://127.0.0.1/auth", "https://app.example.test/callback"),
    ("https://issuer.example.test/auth#fragment", "https://app.example.test/callback"),
])
def test_login_transaction_rejects_unsafe_endpoint_authorities(
    db, authorization_endpoint, redirect_uri
):
    with pytest.raises(ValueError):
        create_login_transaction(
            db,
            authorization_endpoint=authorization_endpoint,
            client_id="rankbridge",
            redirect_uri=redirect_uri,
        )


def test_login_transaction_state_is_consumed_once_under_concurrency(db):
    transaction = create_login_transaction(
        db,
        authorization_endpoint="https://issuer.example.test/authorize",
        client_id="rankbridge",
        redirect_uri="https://app.example.test/auth/callback",
    )
    database_path = db.execute("PRAGMA database_list").fetchone()[2]
    barrier = Barrier(2)

    def consume():
        connection = sqlite3.connect(database_path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            barrier.wait(timeout=5)
            return consume_login_transaction(connection, state=transaction.state)
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: consume(), range(2)))

    assert sum(result is not None for result in results) == 1
    consumed = next(result for result in results if result is not None)
    assert consumed.nonce == transaction.nonce
    assert consumed.code_verifier == transaction.code_verifier


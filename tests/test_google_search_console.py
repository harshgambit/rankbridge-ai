import base64
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from rankbridge.google_search_console import (
    consume_gsc_transaction,
    create_gsc_transaction,
    decrypt_refresh_token,
    disconnect_gsc,
    encrypt_refresh_token,
    get_gsc_refresh_token,
    initialize_gsc_schema,
    save_gsc_connection,
)


KEY = base64.urlsafe_b64encode(b"0123456789abcdef0123456789abcdef").decode()


def test_gsc_oauth_transaction_uses_readonly_scope_pkce_and_single_use(tmp_path):
    import sqlite3
    db = sqlite3.connect(tmp_path / "gsc-state.sqlite3")
    db.row_factory = sqlite3.Row
    initialize_gsc_schema(db)

    transaction = create_gsc_transaction(
        db, client_id="google-client", redirect_uri="https://app.example.test/integrations/google-search-console/callback",
        organization_id="org-a", user_id="user-a",
    )
    assert "webmasters.readonly" in transaction.authorization_url
    assert "code_challenge_method=S256" in transaction.authorization_url
    assert "access_type=offline" in transaction.authorization_url
    assert consume_gsc_transaction(
        db, state=transaction.state, organization_id="org-a", user_id="user-a"
    ).code_verifier == transaction.code_verifier
    assert consume_gsc_transaction(
        db, state=transaction.state, organization_id="org-a", user_id="user-a"
    ) is None


def test_gsc_transaction_is_bound_to_organization_and_user(tmp_path):
    import sqlite3
    db = sqlite3.connect(tmp_path / "gsc-binding.sqlite3")
    db.row_factory = sqlite3.Row
    initialize_gsc_schema(db)
    transaction = create_gsc_transaction(
        db, client_id="client", redirect_uri="https://app.example.test/callback",
        organization_id="org-a", user_id="user-a",
    )
    assert consume_gsc_transaction(
        db, state=transaction.state, organization_id="org-b", user_id="user-a"
    ) is None
    assert consume_gsc_transaction(
        db, state=transaction.state, organization_id="org-a", user_id="user-a"
    ) is not None


def test_refresh_token_encryption_is_authenticated_and_tenant_bound():
    encrypted = encrypt_refresh_token("refresh-secret", KEY, "org-a")
    assert encrypted != b"refresh-secret"
    assert decrypt_refresh_token(encrypted, KEY, "org-a") == "refresh-secret"
    with pytest.raises(Exception):
        decrypt_refresh_token(encrypted, KEY, "org-b")
    tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
    with pytest.raises(Exception):
        decrypt_refresh_token(tampered, KEY, "org-a")


def test_invalid_encryption_keys_are_rejected():
    with pytest.raises(ValueError, match="32 bytes"):
        encrypt_refresh_token("token", base64.urlsafe_b64encode(b"short").decode(), "org-a")


def test_connection_storage_is_encrypted_and_disconnect_removes_it(tmp_path):
    import sqlite3
    db = sqlite3.connect(tmp_path / "gsc-connection.sqlite3")
    db.row_factory = sqlite3.Row
    initialize_gsc_schema(db)
    save_gsc_connection(
        db, organization_id="org-a", user_id="user-a",
        refresh_token="google-refresh-secret", encryption_key=KEY,
    )
    stored = db.execute(
        "SELECT refresh_token_ciphertext FROM gsc_connections WHERE organization_id = ?",
        ("org-a",),
    ).fetchone()[0]
    assert b"google-refresh-secret" not in stored
    assert get_gsc_refresh_token(
        db, organization_id="org-a", encryption_key=KEY
    ) == "google-refresh-secret"
    assert disconnect_gsc(db, organization_id="org-a") is True
    assert get_gsc_refresh_token(
        db, organization_id="org-a", encryption_key=KEY
    ) is None
    assert disconnect_gsc(db, organization_id="org-a") is False

def test_gsc_oauth_state_is_consumed_once_under_concurrency(tmp_path):
    import sqlite3

    database_path = tmp_path / "gsc-concurrent-state.sqlite3"
    db = sqlite3.connect(database_path)
    db.row_factory = sqlite3.Row
    initialize_gsc_schema(db)
    transaction = create_gsc_transaction(
        db,
        client_id="google-client",
        redirect_uri="https://app.example.test/integrations/google-search-console/callback",
        organization_id="org-a",
        user_id="user-a",
    )
    db.commit()
    db.close()
    barrier = Barrier(2)

    def consume():
        connection = sqlite3.connect(database_path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            barrier.wait(timeout=5)
            return consume_gsc_transaction(
                connection,
                state=transaction.state,
                organization_id="org-a",
                user_id="user-a",
            )
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: consume(), range(2)))

    assert sum(result is not None for result in results) == 1
    consumed = next(result for result in results if result is not None)
    assert consumed.code_verifier == transaction.code_verifier

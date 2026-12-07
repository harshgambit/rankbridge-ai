import sqlite3

import pytest

from rankbridge.rate_limits import RateLimitExceeded, consume_rate_limit


@pytest.fixture
def db():
    connection = sqlite3.connect(":memory:")
    connection.execute("""
        CREATE TABLE api_rate_limits (
            subject_type TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            bucket TEXT NOT NULL,
            window_start INTEGER NOT NULL,
            request_count INTEGER NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (subject_type, subject_id, bucket, window_start)
        )
    """)
    yield connection
    connection.close()


def test_fixed_window_allows_limit_then_returns_retry_after(db):
    first = consume_rate_limit(
        db, subject_type="organization", subject_id="org-1",
        bucket="api/minute", limit=2, window_seconds=60, now=121,
    )
    second = consume_rate_limit(
        db, subject_type="organization", subject_id="org-1",
        bucket="api/minute", limit=2, window_seconds=60, now=122,
    )
    assert first.remaining == 1
    assert second.remaining == 0
    assert second.reset_at == 180

    with pytest.raises(RateLimitExceeded) as raised:
        consume_rate_limit(
            db, subject_type="organization", subject_id="org-1",
            bucket="api/minute", limit=2, window_seconds=60, now=125,
        )
    assert raised.value.limit == 2
    assert raised.value.retry_after == 55


def test_window_rollover_resets_the_counter(db):
    consume_rate_limit(
        db, subject_type="organization", subject_id="org-1",
        bucket="api/minute", limit=1, window_seconds=60, now=59,
    )
    result = consume_rate_limit(
        db, subject_type="organization", subject_id="org-1",
        bucket="api/minute", limit=1, window_seconds=60, now=60,
    )
    assert result.remaining == 0
    assert result.reset_at == 120


def test_rate_limits_are_isolated_by_subject_and_bucket(db):
    consume_rate_limit(
        db, subject_type="organization", subject_id="org-1",
        bucket="api/minute", limit=1, window_seconds=60, now=100,
    )
    assert consume_rate_limit(
        db, subject_type="organization", subject_id="org-2",
        bucket="api/minute", limit=1, window_seconds=60, now=100,
    ).remaining == 0
    assert consume_rate_limit(
        db, subject_type="organization", subject_id="org-1",
        bucket="audits/hour", limit=1, window_seconds=3600, now=100,
    ).remaining == 0


def test_old_windows_are_pruned(db):
    consume_rate_limit(
        db, subject_type="organization", subject_id="org-1",
        bucket="api/minute", limit=2, window_seconds=60, now=1,
    )
    consume_rate_limit(
        db, subject_type="organization", subject_id="org-2",
        bucket="api/minute", limit=2, window_seconds=60, now=90_000,
    )
    count = db.execute("SELECT COUNT(*) FROM api_rate_limits").fetchone()[0]
    assert count == 1


@pytest.mark.parametrize(("limit", "window"), [(0, 60), (10, 0), (-1, 60)])
def test_invalid_rate_limit_configuration_is_rejected(db, limit, window):
    with pytest.raises(ValueError):
        consume_rate_limit(
            db, subject_type="organization", subject_id="org-1",
            bucket="api/minute", limit=limit, window_seconds=window, now=100,
        )

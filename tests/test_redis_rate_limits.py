import pytest
import fakeredis

from rankbridge.rate_limits import RateLimitExceeded
from rankbridge.redis_rate_limits import RedisRateLimiter


def test_redis_fixed_window_enforces_limit_atomically():
    client = fakeredis.FakeRedis()
    limiter = RedisRateLimiter(client)

    first = limiter.consume(
        subject_type="organization", subject_id="org-1",
        bucket="api/minute", limit=2, window_seconds=60,
    )
    second = limiter.consume(
        subject_type="organization", subject_id="org-1",
        bucket="api/minute", limit=2, window_seconds=60,
    )

    assert first.remaining == 1
    assert second.remaining == 0
    assert second.reset_at > 0

    with pytest.raises(RateLimitExceeded) as raised:
        limiter.consume(
            subject_type="organization", subject_id="org-1",
            bucket="api/minute", limit=2, window_seconds=60,
        )
    assert raised.value.limit == 2
    assert raised.value.retry_after >= 1


def test_redis_limits_are_isolated_by_tenant_and_bucket():
    client = fakeredis.FakeRedis()
    limiter = RedisRateLimiter(client)

    limiter.consume(
        subject_type="organization", subject_id="org-1",
        bucket="api/minute", limit=1, window_seconds=60,
    )
    assert limiter.consume(
        subject_type="organization", subject_id="org-2",
        bucket="api/minute", limit=1, window_seconds=60,
    ).remaining == 0
    assert limiter.consume(
        subject_type="organization", subject_id="org-1",
        bucket="audits/hour", limit=1, window_seconds=3600,
    ).remaining == 0


@pytest.mark.parametrize(
    ("limit", "window"),
    [(0, 60), (10, 0), (-1, 60)],
)
def test_redis_limiter_rejects_invalid_configuration(limit, window):
    limiter = RedisRateLimiter(fakeredis.FakeRedis())
    with pytest.raises(ValueError):
        limiter.consume(
            subject_type="organization", subject_id="org-1",
            bucket="api/minute", limit=limit, window_seconds=window,
        )


def test_api_requires_redis_url_when_redis_backend_is_selected(monkeypatch, tmp_path):
    from rankbridge.api import create_app

    monkeypatch.setenv("RANKBRIDGE_RATE_LIMIT_BACKEND", "redis")
    monkeypatch.delenv("RANKBRIDGE_REDIS_URL", raising=False)
    with pytest.raises(RuntimeError, match="RANKBRIDGE_REDIS_URL"):
        create_app(api_key="x" * 32, database_path=str(tmp_path / "api.sqlite3"))

"""Redis-backed fixed-window rate limiting for multi-process deployments."""

from __future__ import annotations

import hashlib

from .rate_limits import RateLimitExceeded, RateLimitState


_CONSUME_SCRIPT = """
local time_parts = redis.call('TIME')
local now = tonumber(time_parts[1])
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local window_start = math.floor(now / window) * window
local reset_at = window_start + window
local key = KEYS[1] .. ':' .. window_start
local count = redis.call('INCR', key)
if count == 1 then
    redis.call('EXPIREAT', key, reset_at)
end
return {count, reset_at, now}
"""


class RedisRateLimiter:
    """Atomic fixed-window limiter using Redis server time and Lua."""

    def __init__(self, client, *, key_prefix: str = "rankbridge:rate-limit") -> None:
        self.client = client
        self.key_prefix = key_prefix.rstrip(":")

    def consume(
        self,
        *,
        subject_type: str,
        subject_id: str,
        bucket: str,
        limit: int,
        window_seconds: int,
    ) -> RateLimitState:
        if not subject_type or not subject_id or not bucket:
            raise ValueError("Rate-limit subject and bucket identifiers are required.")
        if limit < 1 or window_seconds < 1:
            raise ValueError("Rate limit and window duration must be positive.")

        # Hash identifiers so tenant IDs and operator labels are not exposed in Redis keys.
        identity = "\0".join((subject_type, subject_id, bucket)).encode("utf-8")
        digest = hashlib.sha256(identity).hexdigest()
        result = self.client.eval(
            _CONSUME_SCRIPT,
            1,
            f"{self.key_prefix}:{digest}",
            window_seconds,
            limit,
        )
        count, reset_at, now = (int(value) for value in result)
        if count > limit:
            raise RateLimitExceeded(
                limit=limit,
                retry_after=reset_at - now,
                reset_at=reset_at,
            )
        return RateLimitState(
            limit=limit,
            remaining=limit - count,
            reset_at=reset_at,
        )

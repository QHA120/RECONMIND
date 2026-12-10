from __future__ import annotations

import threading
import time
from collections import deque

from fastapi import Request, status

from reconmind.core.errors import APIv1Error


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-key sliding-window rate limiter."""

    def __init__(
        self,
        *,
        max_requests: int = 120,
        window_seconds: float = 60.0,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                raise APIv1Error(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    "rate_limited",
                    "Too many requests. Please slow down and try again shortly.",
                )

            bucket.append(now)


DEFAULT_V1_RATE_LIMITER = SlidingWindowRateLimiter(
    max_requests=120,
    window_seconds=60.0,
)


def client_ip_from_request(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded.strip():
        first = forwarded.split(",")[0].strip()
        if first:
            return first[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


def enforce_rate_limit(
    request: Request,
    *,
    user_id: str | None = None,
    limiter: SlidingWindowRateLimiter | None = None,
) -> None:
    active_limiter = limiter or getattr(
        request.app.state,
        "v1_rate_limiter",
        DEFAULT_V1_RATE_LIMITER,
    )
    ip = client_ip_from_request(request)
    active_limiter.check(f"ip:{ip}")
    if user_id:
        active_limiter.check(f"user:{user_id}")

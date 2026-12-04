"""Optional Redis backend with automatic thread-safe in-memory fallback."""

import threading
import time
from collections import deque

import redis


class RateLimitAndCacheBackend:
    """Provides sliding-window rate limiting using Redis or local memory."""

    def __init__(self, redis_url: str = "", limit_per_minute: int = 6000) -> None:
        self.limit_per_minute = limit_per_minute
        self._lock = threading.Lock()
        self._local_windows: dict[str, deque[float]] = {}
        self._redis_client: redis.Redis | None = None
        self.backend_mode = "in_memory"

        if redis_url:
            try:
                client = redis.Redis.from_url(redis_url, decode_responses=True, socket_timeout=0.5)
                client.ping()
                self._redis_client = client
                self.backend_mode = "redis"
            except Exception:
                # Graceful fallback when Redis is unreachable
                self._redis_client = None
                self.backend_mode = "in_memory_fallback"

    def allow_request(self, key: str = "global") -> bool:
        """Check whether a caller key is within the configured per-minute rate limit."""
        if self._redis_client is not None:
            try:
                bucket = int(time.time() // 60)
                rkey = f"vg:rl:{key}:{bucket}"
                count = self._redis_client.incr(rkey)
                if count == 1:
                    self._redis_client.expire(rkey, 70)
                return int(count) <= self.limit_per_minute
            except Exception:
                # Fall back to local window if Redis transiently errors
                pass

        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            q = self._local_windows.setdefault(key, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.limit_per_minute:
                return False
            q.append(now)
            return True

    def healthcheck(self) -> str:
        if self._redis_client is not None:
            try:
                self._redis_client.ping()
                return "redis:ok"
            except Exception:
                return "redis:degraded_fallback"
        return "in_memory:ok"

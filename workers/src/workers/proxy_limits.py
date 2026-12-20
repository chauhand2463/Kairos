"""Rate and concurrency limiters shared by all egress-proxy processes.

The PostgreSQL implementation uses transactional advisory locks, so limits are
enforced across processes and survive proxy restarts. Tests and non-PostgreSQL
setups use the in-memory limiter.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Protocol

from sqlalchemy import Engine, text


class RateLimitExceeded(RuntimeError):
    """Raised when a rate or concurrency limit would be exceeded."""


class ProxyLimiter(Protocol):
    def acquire(
        self,
        *,
        assessment_id: str,
        target_host: str,
        rps: float,
        concurrency: int,
        global_concurrency: int,
    ) -> Callable[[], None]:
        """Reserve one request slot and return a one-shot release callback."""
        ...


class _TokenBucket:
    def __init__(self, rate_per_second: float, *, burst: float | None = None) -> None:
        self.rate = float(rate_per_second)
        self.capacity = float(burst if burst is not None else max(1.0, rate_per_second))
        self.tokens = self.capacity
        self.updated = time.monotonic()

    def consume(self, amount: float = 1.0) -> None:
        now = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + max(0.0, now - self.updated) * self.rate)
        self.updated = now
        if self.tokens < amount:
            raise RateLimitExceeded("rate limit exceeded")
        self.tokens -= amount


class InMemoryProxyLimiter:
    """Process-local limiter; used by tests and non-PostgreSQL deployments."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_assessment: dict[str, _TokenBucket] = {}
        self._by_target: dict[str, _TokenBucket] = {}
        self._inflight: dict[str, int] = {}
        self._global_inflight = 0

    def _bucket(self, table: dict[str, _TokenBucket], key: str, rate: float) -> _TokenBucket:
        bucket = table.get(key)
        cap = max(1.0, float(rate))
        if bucket is None or bucket.rate != float(rate) or bucket.capacity != cap:
            bucket = _TokenBucket(rate, burst=cap)
            table[key] = bucket
        return bucket

    def acquire(
        self,
        *,
        assessment_id: str,
        target_host: str,
        rps: float,
        concurrency: int,
        global_concurrency: int,
    ) -> Callable[[], None]:
        limit = max(1, int(concurrency))
        global_limit = max(1, int(global_concurrency))
        with self._lock:
            if self._global_inflight >= global_limit:
                raise RateLimitExceeded("global concurrency limit exceeded")
            current = self._inflight.get(assessment_id, 0)
            if current >= limit:
                raise RateLimitExceeded("concurrency limit exceeded")
            assessment_bucket = self._bucket(self._by_assessment, assessment_id, rps)
            target_bucket = self._bucket(self._by_target, f"{assessment_id}:{target_host}", rps)
            assessment_bucket.consume(1.0)
            target_bucket.consume(1.0)
            self._inflight[assessment_id] = current + 1
            self._global_inflight += 1

        released = False

        def release() -> None:
            nonlocal released
            if released:
                return
            released = True
            with self._lock:
                current = self._inflight.get(assessment_id, 0)
                if current <= 1:
                    self._inflight.pop(assessment_id, None)
                else:
                    self._inflight[assessment_id] = current - 1
                self._global_inflight = max(0, self._global_inflight - 1)

        return release


class PostgresProxyLimiter:
    """Database-backed limiter using advisory locks and token buckets."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    @staticmethod
    def _lock(connection: object, key: str) -> None:
        connection.execute(  # type: ignore[attr-defined]
            text("SELECT pg_advisory_xact_lock(hashtext(:key)::bigint)"), {"key": key}
        )

    def _consume_token(self, connection: object, key: str, rps: float) -> None:
        self._lock(connection, f"rate:{key}")
        capacity = max(1.0, float(rps))
        available = connection.execute(  # type: ignore[attr-defined]
            text(
                """
                INSERT INTO proxy_rate_tokens (bucket_key, tokens, updated_at)
                VALUES (:key, :capacity, clock_timestamp())
                ON CONFLICT (bucket_key) DO UPDATE SET
                    tokens = LEAST(
                        :capacity,
                        proxy_rate_tokens.tokens
                        + EXTRACT(EPOCH FROM (
                            clock_timestamp() - proxy_rate_tokens.updated_at
                        )) * :rate
                    ),
                    updated_at = clock_timestamp()
                RETURNING tokens
                """
            ),
            {"key": f"proxy:{key}", "capacity": capacity, "rate": float(rps)},
        ).scalar_one()
        if float(available) < 1.0:
            raise RateLimitExceeded("rate limit exceeded")
        connection.execute(  # type: ignore[attr-defined]
            text("UPDATE proxy_rate_tokens SET tokens = tokens - 1 WHERE bucket_key = :key"),
            {"key": f"proxy:{key}"},
        )

    def acquire(
        self,
        *,
        assessment_id: str,
        target_host: str,
        rps: float,
        concurrency: int,
        global_concurrency: int,
    ) -> Callable[[], None]:
        limit = max(1, int(concurrency))
        global_limit = max(1, int(global_concurrency))
        with self._engine.begin() as connection:
            self._lock(connection, "concurrency:global")
            global_active = connection.execute(
                text("SELECT active FROM proxy_global_concurrency WHERE slot = 'global'")
            ).scalar_one()
            if int(global_active) >= global_limit:
                raise RateLimitExceeded("global concurrency limit exceeded")
            connection.execute(
                text(
                    "UPDATE proxy_global_concurrency SET active = active + 1 WHERE slot = 'global'"
                )
            )

            self._consume_token(connection, f"assessment:{assessment_id}", rps)
            self._consume_token(connection, f"target:{assessment_id}:{target_host}", rps)
            self._lock(connection, f"concurrency:{assessment_id}")
            active = connection.execute(
                text("SELECT active FROM proxy_concurrency WHERE assessment_id = :key"),
                {"key": assessment_id},
            ).scalar_one_or_none()
            if active is None:
                connection.execute(
                    text("INSERT INTO proxy_concurrency (assessment_id, active) VALUES (:key, 1)"),
                    {"key": assessment_id},
                )
            else:
                if int(active) >= limit:
                    raise RateLimitExceeded("concurrency limit exceeded")
                connection.execute(
                    text(
                        "UPDATE proxy_concurrency SET active = active + 1 "
                        "WHERE assessment_id = :key"
                    ),
                    {"key": assessment_id},
                )

        released = False

        def release() -> None:
            nonlocal released
            if released:
                return
            released = True
            with self._engine.begin() as connection:
                self._lock(connection, "concurrency:global")
                self._lock(connection, f"concurrency:{assessment_id}")
                connection.execute(
                    text(
                        "UPDATE proxy_concurrency "
                        "SET active = GREATEST(0, active - 1) "
                        "WHERE assessment_id = :key"
                    ),
                    {"key": assessment_id},
                )
                connection.execute(
                    text(
                        "UPDATE proxy_global_concurrency "
                        "SET active = GREATEST(0, active - 1) WHERE slot = 'global'"
                    )
                )

        return release

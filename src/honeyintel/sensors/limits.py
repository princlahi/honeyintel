"""Rate limiting and connection caps shared by all sensors.

The goal is resource safety: a single source (or a botnet) must not be able to
exhaust file descriptors, memory or disk on the honeypot host.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

from honeyintel.config import LimitsConfig


@dataclass
class TokenBucket:
    """Classic token bucket: ``rate`` tokens per second, up to ``burst``."""

    rate: float
    burst: float
    tokens: float
    updated: float

    def allow(self, now: float, cost: float = 1.0) -> bool:
        """Consume ``cost`` tokens if available."""
        elapsed = max(0.0, now - self.updated)
        self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
        self.updated = now
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False


class KeyedRateLimiter:
    """Per-key token buckets kept in a bounded LRU map."""

    def __init__(
        self,
        rate: float,
        burst: float,
        max_keys: int = 50_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rate = rate
        self.burst = burst
        self.max_keys = max(1, max_keys)
        self.clock = clock
        self._buckets: OrderedDict[str, TokenBucket] = OrderedDict()

    def allow(self, key: str) -> bool:
        """Return ``True`` if ``key`` may proceed now."""
        now = self.clock()
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = TokenBucket(self.rate, self.burst, self.burst, now)
            self._buckets[key] = bucket
            if len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
        else:
            self._buckets.move_to_end(key)
        return bucket.allow(now)

    def __len__(self) -> int:
        return len(self._buckets)


class LogThrottle:
    """Allow an action at most once per ``interval`` seconds per key.

    Used so that rate-limit events cannot themselves flood the event log.
    """

    def __init__(self, interval: float, max_keys: int = 10_000, clock: Callable[[], float] = time.monotonic) -> None:
        self.interval = interval
        self.max_keys = max_keys
        self.clock = clock
        self._last: OrderedDict[str, float] = OrderedDict()

    def allow(self, key: str) -> bool:
        now = self.clock()
        last = self._last.get(key)
        if last is not None and now - last < self.interval:
            return False
        self._last[key] = now
        self._last.move_to_end(key)
        if len(self._last) > self.max_keys:
            self._last.popitem(last=False)
        return True


class ConnectionGuard:
    """Admission control for new connections.

    Enforces a global concurrency cap, a per-IP concurrency cap and a per-IP
    new-connection rate. Every successful :meth:`try_acquire` must be paired
    with exactly one :meth:`release`.
    """

    def __init__(self, cfg: LimitsConfig, clock: Callable[[], float] = time.monotonic) -> None:
        self.cfg = cfg
        self._rate = KeyedRateLimiter(cfg.conn_rate_per_ip, cfg.conn_burst_per_ip, cfg.max_tracked_ips, clock)
        self._active: dict[str, int] = {}
        self.total_active = 0
        self.throttle = LogThrottle(cfg.ratelimit_log_interval_s, clock=clock)

    def try_acquire(self, ip: str) -> str | None:
        """Admit a connection from ``ip``.

        Returns:
            ``None`` if admitted, otherwise the rejection reason
            (``max_connections``, ``max_connections_per_ip`` or ``conn_rate``).
        """
        if self.total_active >= self.cfg.max_connections:
            return "max_connections"
        if self._active.get(ip, 0) >= self.cfg.max_connections_per_ip:
            return "max_connections_per_ip"
        if not self._rate.allow(ip):
            return "conn_rate"
        self._active[ip] = self._active.get(ip, 0) + 1
        self.total_active += 1
        return None

    def release(self, ip: str) -> None:
        """Release a slot previously acquired for ``ip``."""
        count = self._active.get(ip, 0)
        if count <= 1:
            self._active.pop(ip, None)
        else:
            self._active[ip] = count - 1
        self.total_active = max(0, self.total_active - 1)

    def active_for(self, ip: str) -> int:
        """Number of open connections from ``ip``."""
        return self._active.get(ip, 0)

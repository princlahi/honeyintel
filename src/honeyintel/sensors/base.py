"""Shared plumbing for all sensors: connection context, admission, event emission."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from honeyintel.config import AppConfig
from honeyintel.logutil import get_logger
from honeyintel.schema import EventType, make_event, new_id, normalize_ip
from honeyintel.sensors.eventlog import EventLog
from honeyintel.sensors.limits import ConnectionGuard
from honeyintel.sensors.payloads import PayloadStore

log = get_logger(__name__)


@dataclass
class ConnectionContext:
    """State of one attacker TCP connection."""

    session_id: str
    src_ip: str
    src_port: int | None
    dst_port: int | None
    opened: float = field(default_factory=time.monotonic)
    admitted: bool = False
    closed: bool = False
    auth_attempts: int = 0
    failed_logins: int = 0
    username: str | None = None
    logged_in: bool = False
    commands: int = 0
    version_logged: bool = False
    kex_logged: bool = False

    @property
    def duration(self) -> float:
        return time.monotonic() - self.opened


def peer_address(peer: Any) -> tuple[str, int | None]:
    """Extract ``(ip, port)`` from a transport ``peername`` (IPv4 or IPv6 tuple)."""
    if isinstance(peer, (tuple, list)) and peer:
        try:
            ip = normalize_ip(str(peer[0]))
        except ValueError:
            ip = "0.0.0.0"
        port = int(peer[1]) if len(peer) > 1 and isinstance(peer[1], int) else None
        return ip, port
    return "0.0.0.0", None


class BaseSensor:
    """Common functionality: admission control, structured events, payload capture."""

    name = "base"

    def __init__(self, cfg: AppConfig, events: EventLog, payloads: PayloadStore) -> None:
        self.cfg = cfg
        self.events = events
        self.payloads = payloads
        self.guard = ConnectionGuard(cfg.sensors.limits)
        self.sensor_id = cfg.sensors.sensor_id
        self.bound_port: int | None = None

    def advertised_port(self) -> int | None:
        """The public port reported in events (e.g. 22 while listening on 2222)."""
        raise NotImplementedError

    def new_context(self, peer: Any) -> ConnectionContext:
        ip, port = peer_address(peer)
        return ConnectionContext(new_id(), ip, port, self.advertised_port())

    def emit(self, ctx: ConnectionContext, event_type: EventType, **payload: Any) -> None:
        """Write one event for ``ctx`` to the event log."""
        self.events.write(
            make_event(
                sensor=self.name,
                event_type=event_type,
                session_id=ctx.session_id,
                src_ip=ctx.src_ip,
                src_port=ctx.src_port,
                dst_port=ctx.dst_port,
                sensor_id=self.sensor_id,
                **payload,
            )
        )

    def admit(self, ctx: ConnectionContext) -> bool:
        """Apply connection limits. Emits ``connection.open`` or a throttled ``sensor.ratelimit``."""
        reason = self.guard.try_acquire(ctx.src_ip)
        if reason is not None:
            if self.guard.throttle.allow(f"{ctx.src_ip}|{reason}"):
                self.emit(ctx, EventType.RATE_LIMITED, reason=reason)
            return False
        ctx.admitted = True
        self.emit(ctx, EventType.CONNECTION_OPEN)
        return True

    def finish(self, ctx: ConnectionContext, reason: str) -> None:
        """Emit ``connection.close`` and release the admission slot (idempotent)."""
        if not ctx.admitted or ctx.closed:
            return
        ctx.closed = True
        self.emit(ctx, EventType.CONNECTION_CLOSE, duration_s=round(ctx.duration, 3), reason=reason)
        self.guard.release(ctx.src_ip)

    def capture(self, ctx: ConnectionContext, source: str, data: bytes, url: str | None = None) -> None:
        """Hash (and if enabled store) an inert payload blob and emit ``payload.capture``."""
        if not data:
            return
        stored = self.payloads.store(data)
        extra: dict[str, Any] = {"url": url} if url else {}
        self.emit(
            ctx,
            EventType.PAYLOAD_CAPTURE,
            sha256=stored.sha256,
            size=stored.size,
            source=source,
            stored=stored.stored,
            truncated=stored.truncated,
            **extra,
        )

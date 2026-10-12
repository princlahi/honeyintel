"""Common event schema shared by every sensor, the simulator and the engine.

Every sensor writes one JSON object per line (JSON Lines) with this envelope::

    {
      "schema": 1,
      "event_id": "4f1c...",            # unique, used for idempotent ingest
      "timestamp": "2026-10-12T09:14:03.120391Z",   # UTC, ISO 8601
      "sensor": "ssh" | "http" | "telnet",
      "sensor_id": "hp-01",             # which honeypot host produced it
      "event_type": "auth.attempt",     # see EventType
      "session_id": "9b2e...",          # one TCP connection
      "src_ip": "203.0.113.7",
      "src_port": 51123,
      "dst_port": 22,                   # the port the attacker targeted
      "payload": { ... type specific fields ... }
    }

The payload fields per event type are documented on :class:`EventType`.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

SCHEMA_VERSION = 1


class Sensor(StrEnum):
    """Sensor (protocol) names."""

    SSH = "ssh"
    HTTP = "http"
    TELNET = "telnet"


class EventType(StrEnum):
    """Event types and their payload fields.

    * ``connection.open``  - {}
    * ``connection.close`` - ``duration_s``, ``reason``
    * ``client.version``   - ``client_version`` (SSH identification string)
    * ``client.kex``       - ``hassh``, ``hassh_algorithms``
    * ``auth.attempt``     - ``username``, ``password``, ``method``, ``success``,
      optional ``key_type`` / ``key_fingerprint`` for public keys
    * ``shell.command``    - ``command``, ``program``, ``known``, ``urls``,
      ``exec`` (True for SSH exec requests), ``truncated``
    * ``http.request``     - ``method``, ``path``, ``query``, ``version``,
      ``headers``, ``user_agent``, ``body``, ``body_size``, ``body_sha256``,
      ``body_truncated``, ``status``, ``route``, optional ``honeytoken``
    * ``payload.capture``  - ``sha256``, ``size``, ``source``, ``stored``,
      ``truncated``, optional ``url``
    * ``ssh.forward_request`` - ``dest_host``, ``dest_port``, ``kind``
    * ``sensor.ratelimit`` - ``reason``
    * ``protocol.error``   - ``error``, ``preview``
    """

    CONNECTION_OPEN = "connection.open"
    CONNECTION_CLOSE = "connection.close"
    CLIENT_VERSION = "client.version"
    CLIENT_KEX = "client.kex"
    AUTH_ATTEMPT = "auth.attempt"
    SHELL_COMMAND = "shell.command"
    HTTP_REQUEST = "http.request"
    PAYLOAD_CAPTURE = "payload.capture"
    FORWARD_REQUEST = "ssh.forward_request"
    RATE_LIMITED = "sensor.ratelimit"
    PROTOCOL_ERROR = "protocol.error"


REQUIRED_FIELDS: tuple[str, ...] = (
    "event_id",
    "timestamp",
    "sensor",
    "event_type",
    "session_id",
    "src_ip",
)


def utc_now() -> datetime:
    """Return the current time as an aware UTC datetime."""
    return datetime.now(UTC)


def format_ts(ts: datetime) -> str:
    """Format a datetime as ISO 8601 UTC with microseconds and a ``Z`` suffix."""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def new_id() -> str:
    """Return a new random identifier (32 hex chars)."""
    return uuid.uuid4().hex


def normalize_ip(value: str) -> str:
    """Validate and canonicalise an IP address string.

    IPv4-mapped IPv6 addresses (``::ffff:1.2.3.4``), which dual-stack sockets
    report for IPv4 clients, are converted to plain IPv4.

    Raises:
        ValueError: if ``value`` is not a valid IPv4/IPv6 address.
    """
    addr = ipaddress.ip_address(str(value).strip().split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def make_event(
    *,
    sensor: str,
    event_type: str,
    session_id: str,
    src_ip: str,
    src_port: int | None,
    dst_port: int | None,
    sensor_id: str,
    timestamp: datetime | None = None,
    event_id: str | None = None,
    **payload: Any,
) -> dict[str, Any]:
    """Build an event dictionary in the common schema.

    Args:
        sensor: sensor name (``ssh``/``http``/``telnet``).
        event_type: one of :class:`EventType`.
        session_id: identifier of the TCP connection.
        src_ip: attacker IP address.
        src_port: attacker source port.
        dst_port: targeted (public) port.
        sensor_id: identifier of the honeypot host.
        timestamp: event time (defaults to now).
        event_id: explicit event id (defaults to a random UUID).
        **payload: event type specific fields.
    """
    return {
        "schema": SCHEMA_VERSION,
        "event_id": event_id or new_id(),
        "timestamp": format_ts(timestamp or utc_now()),
        "sensor": str(sensor),
        "sensor_id": sensor_id,
        "event_type": str(event_type),
        "session_id": session_id,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "payload": payload,
    }

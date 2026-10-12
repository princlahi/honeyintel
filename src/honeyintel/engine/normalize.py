"""Normalisation layer: raw JSON records -> flat ``events`` rows.

Accepted inputs:

* honeyintel's native schema (see :mod:`honeyintel.schema`);
* Cowrie JSON logs (``cowrie.json``), mapped onto the same event types, so the
  engine can analyse data from an existing Cowrie deployment too.

Every row keeps the full (size-capped) payload as JSON alongside promoted
columns used for fast querying (username, password, command, path, ...).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from honeyintel.schema import REQUIRED_FIELDS, EventType, Sensor, normalize_ip
from honeyintel.textutil import decode_deep, extract_urls

MAX_PAYLOAD_JSON = 65_536
MAX_TEXT = 8_192
_EVENT_TYPES = {e.value for e in EventType}
_SENSORS = {s.value for s in Sensor}


class NormalizationError(ValueError):
    """The record cannot be mapped onto the event schema."""


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO 8601 (with ``Z`` or offset) or epoch seconds/ms into naive UTC."""
    if isinstance(value, bool):
        raise NormalizationError("invalid timestamp")
    if isinstance(value, (int, float)):
        seconds = value / 1000.0 if value > 1e12 else float(value)
        try:
            ts = datetime.fromtimestamp(seconds, UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise NormalizationError(f"invalid epoch timestamp {value!r}") from exc
    elif isinstance(value, str):
        text = value.strip().replace("Z", "+00:00").replace("z", "+00:00")
        try:
            ts = datetime.fromisoformat(text)
        except ValueError as exc:
            raise NormalizationError(f"invalid timestamp {value!r}") from exc
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
    else:
        raise NormalizationError("missing or invalid timestamp")
    ts = ts.astimezone(UTC).replace(tzinfo=None)
    if not 2000 <= ts.year <= 2100:
        raise NormalizationError(f"timestamp out of range: {ts.isoformat()}")
    return ts


def _port(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text[:limit]


def _payload_json(payload: dict[str, Any]) -> str:
    text = json.dumps(payload, ensure_ascii=True, default=str, separators=(",", ":"))
    if len(text) <= MAX_PAYLOAD_JSON:
        return text
    shrunk = {k: (v[:2048] if isinstance(v, str) else v) for k, v in payload.items()}
    shrunk["_truncated"] = True
    text = json.dumps(shrunk, ensure_ascii=True, default=str, separators=(",", ":"))
    return text[:MAX_PAYLOAD_JSON] if len(text) > MAX_PAYLOAD_JSON else text


def http_urls(payload: dict[str, Any]) -> list[str]:
    """URLs embedded in an HTTP request (e.g. dropper URLs inside exploit strings)."""
    headers = payload.get("headers") if isinstance(payload.get("headers"), dict) else {}
    parts = [
        str(payload.get("path", "")),
        str(payload.get("query", "")),
        str(payload.get("body", "")),
        *(str(v) for k, v in headers.items() if k not in ("host", "referer", "origin")),
    ]
    return extract_urls(decode_deep(" ".join(parts)))


def _base_row(
    event_id: str, ts: datetime, sensor: str, event_type: str, rec: dict[str, Any], ip: str
) -> dict[str, Any]:
    return {
        "event_id": event_id[:64],
        "ts": ts,
        "sensor": sensor,
        "sensor_id": _text(rec.get("sensor_id") or rec.get("sensor"), 64),
        "event_type": event_type,
        "session_id": str(rec.get("session_id") or rec.get("session") or "unknown")[:64],
        "attacker_session": None,
        "src_ip": ip,
        "src_port": _port(rec.get("src_port")),
        "dst_port": _port(rec.get("dst_port")),
        "username": None,
        "password": None,
        "auth_method": None,
        "auth_success": None,
        "command": None,
        "http_method": None,
        "http_path": None,
        "http_status": None,
        "user_agent": None,
        "client_version": None,
        "hassh": None,
        "sha256": None,
        "urls": None,
        "payload": "{}",
    }


def _promote(row: dict[str, Any], event_type: str, payload: dict[str, Any]) -> None:
    """Copy frequently queried payload fields into dedicated columns."""
    urls: list[str] = []
    if event_type == EventType.AUTH_ATTEMPT:
        row["username"] = _text(payload.get("username"), 256)
        row["password"] = _text(payload.get("password"), 256)
        row["auth_method"] = _text(payload.get("method"), 32)
        row["auth_success"] = bool(payload.get("success", False))
    elif event_type == EventType.SHELL_COMMAND:
        row["command"] = _text(payload.get("command"))
        raw_urls = payload.get("urls")
        urls = [str(u) for u in raw_urls if u] if isinstance(raw_urls, list) else []
        urls = urls or extract_urls(row["command"] or "")
    elif event_type == EventType.HTTP_REQUEST:
        row["http_method"] = _text(payload.get("method"), 16)
        row["http_path"] = _text(payload.get("path"), 2048)
        try:
            row["http_status"] = int(payload["status"]) if payload.get("status") is not None else None
        except (TypeError, ValueError):
            row["http_status"] = None
        row["user_agent"] = _text(payload.get("user_agent"), 512)
        urls = http_urls(payload)
    elif event_type == EventType.CLIENT_VERSION:
        row["client_version"] = _text(payload.get("client_version"), 255)
    elif event_type == EventType.CLIENT_KEX:
        row["hassh"] = _text(payload.get("hassh"), 32)
    elif event_type == EventType.PAYLOAD_CAPTURE:
        row["sha256"] = _text(payload.get("sha256"), 64)
        if payload.get("url"):
            urls = [str(payload["url"])]
    if urls:
        row["urls"] = json.dumps(urls[:50])
    row["payload"] = _payload_json(payload)


def normalize_native(rec: dict[str, Any]) -> dict[str, Any]:
    """Validate and flatten a native honeyintel event."""
    missing = [f for f in REQUIRED_FIELDS if rec.get(f) in (None, "")]
    if missing:
        raise NormalizationError(f"missing field(s): {', '.join(missing)}")
    event_type = str(rec["event_type"])
    if event_type not in _EVENT_TYPES:
        raise NormalizationError(f"unknown event_type {event_type!r}")
    sensor = str(rec["sensor"]).lower()
    if sensor not in _SENSORS:
        raise NormalizationError(f"unknown sensor {sensor!r}")
    try:
        ip = normalize_ip(str(rec["src_ip"]))
    except ValueError as exc:
        raise NormalizationError(f"invalid src_ip {rec['src_ip']!r}") from exc
    payload = rec.get("payload") or {}
    if not isinstance(payload, dict):
        raise NormalizationError("payload must be an object")
    row = _base_row(str(rec["event_id"]), parse_timestamp(rec["timestamp"]), sensor, event_type, rec, ip)
    _promote(row, event_type, payload)
    return row


_COWRIE_TYPES: dict[str, EventType] = {
    "cowrie.session.connect": EventType.CONNECTION_OPEN,
    "cowrie.session.closed": EventType.CONNECTION_CLOSE,
    "cowrie.client.version": EventType.CLIENT_VERSION,
    "cowrie.client.kex": EventType.CLIENT_KEX,
    "cowrie.login.failed": EventType.AUTH_ATTEMPT,
    "cowrie.login.success": EventType.AUTH_ATTEMPT,
    "cowrie.command.input": EventType.SHELL_COMMAND,
    "cowrie.session.file_download": EventType.PAYLOAD_CAPTURE,
    "cowrie.session.file_upload": EventType.PAYLOAD_CAPTURE,
    "cowrie.direct-tcpip.request": EventType.FORWARD_REQUEST,
}


def normalize_cowrie(rec: dict[str, Any]) -> dict[str, Any] | None:
    """Map a Cowrie JSON event. Returns ``None`` for Cowrie events we do not use."""
    event_type = _COWRIE_TYPES.get(str(rec.get("eventid")))
    if event_type is None:
        return None
    if not rec.get("src_ip") or not rec.get("timestamp"):
        raise NormalizationError("cowrie record without src_ip/timestamp")
    try:
        ip = normalize_ip(str(rec["src_ip"]))
    except ValueError as exc:
        raise NormalizationError(f"invalid src_ip {rec['src_ip']!r}") from exc
    sensor = Sensor.TELNET.value if str(rec.get("protocol", "ssh")).lower() == "telnet" else Sensor.SSH.value
    digest = hashlib.sha1(json.dumps(rec, sort_keys=True, default=str).encode(), usedforsecurity=False).hexdigest()
    payload: dict[str, Any] = {}
    if event_type == EventType.CONNECTION_CLOSE:
        payload = {"duration_s": rec.get("duration"), "reason": "cowrie"}
    elif event_type == EventType.CLIENT_VERSION:
        payload = {"client_version": rec.get("version")}
    elif event_type == EventType.CLIENT_KEX:
        payload = {"hassh": rec.get("hassh"), "hassh_algorithms": rec.get("hasshAlgorithms")}
    elif event_type == EventType.AUTH_ATTEMPT:
        payload = {
            "username": rec.get("username"),
            "password": rec.get("password"),
            "method": "password" if sensor == "ssh" else "telnet",
            "success": rec.get("eventid") == "cowrie.login.success",
        }
    elif event_type == EventType.SHELL_COMMAND:
        command = str(rec.get("input", ""))
        payload = {"command": command, "urls": extract_urls(command), "exec": False}
    elif event_type == EventType.PAYLOAD_CAPTURE:
        payload = {"sha256": rec.get("shasum"), "size": rec.get("size"), "source": "cowrie", "url": rec.get("url")}
    elif event_type == EventType.FORWARD_REQUEST:
        payload = {"kind": "direct-tcpip", "dest_host": rec.get("dst_ip"), "dest_port": rec.get("dst_port")}
    base = {**rec, "sensor_id": rec.get("sensor"), "session_id": rec.get("session")}
    if event_type == EventType.FORWARD_REQUEST:
        base["dst_port"] = None
    row = _base_row(f"cw-{digest[:29]}", parse_timestamp(rec["timestamp"]), sensor, event_type.value, base, ip)
    _promote(row, event_type.value, payload)
    return row


def normalize_record(rec: Any) -> dict[str, Any] | None:
    """Normalise one parsed JSON value. ``None`` means "valid but intentionally skipped".

    Raises:
        NormalizationError: if the record is malformed.
    """
    if not isinstance(rec, dict):
        raise NormalizationError("record is not a JSON object")
    if str(rec.get("eventid", "")).startswith("cowrie."):
        return normalize_cowrie(rec)
    return normalize_native(rec)

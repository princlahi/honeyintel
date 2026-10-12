"""Event log, limits, payload store, login policy, HASSH, Telnet decoding."""

from __future__ import annotations

import gzip
import json
import random
import struct
from pathlib import Path

import pytest

from honeyintel.config import LimitsConfig
from honeyintel.sensors.auth import LoginPolicy
from honeyintel.sensors.base import peer_address
from honeyintel.sensors.eventlog import EventLog
from honeyintel.sensors.hassh import build_kexinit, hassh_from_algorithms, parse_kexinit
from honeyintel.sensors.limits import ConnectionGuard, KeyedRateLimiter, LogThrottle, TokenBucket
from honeyintel.sensors.payloads import PayloadStore
from honeyintel.sensors.telnet import DO, IAC, SB, SE, WILL, TelnetDecoder


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def test_eventlog_writes_ascii_jsonl(tmp_path: Path) -> None:
    log = EventLog(tmp_path)
    assert log.write({"cmd": "echo \x1b[31m héllo"})
    log.close()
    raw = (tmp_path / "events.jsonl").read_bytes()
    assert raw.isascii() and b"\\u001b" in raw
    assert json.loads(raw)["cmd"].startswith("echo \x1b")


def test_eventlog_rotation_and_retention(tmp_path: Path) -> None:
    log = EventLog(tmp_path, max_bytes=1024, keep=2)
    for i in range(200):
        log.write({"i": i, "pad": "x" * 40})
    log.close()
    rotated = sorted(tmp_path.glob("events-*.jsonl"))
    assert len(rotated) == 2
    assert (tmp_path / "events.jsonl").stat().st_size <= 1024
    assert log.written == 200


def test_eventlog_drops_unserialisable(tmp_path: Path) -> None:
    log = EventLog(tmp_path)

    class Weird:
        def __str__(self) -> str:
            raise TypeError("nope")

    assert log.write({"x": Weird()}) is False
    assert log.dropped == 1


def test_token_bucket_and_keyed_limiter() -> None:
    bucket = TokenBucket(rate=1.0, burst=2, tokens=2, updated=0.0)
    assert bucket.allow(0.0) and bucket.allow(0.0)
    assert not bucket.allow(0.0)
    assert bucket.allow(1.0)
    clock = Clock()
    limiter = KeyedRateLimiter(rate=1.0, burst=1, max_keys=2, clock=clock)
    assert limiter.allow("a") and not limiter.allow("a")
    limiter.allow("b")
    limiter.allow("c")
    assert len(limiter) == 2  # LRU bounded


def test_log_throttle() -> None:
    clock = Clock()
    throttle = LogThrottle(60, clock=clock)
    assert throttle.allow("k") and not throttle.allow("k")
    clock.t = 61
    assert throttle.allow("k")


def test_connection_guard_caps() -> None:
    clock = Clock()
    guard = ConnectionGuard(
        LimitsConfig(max_connections=3, max_connections_per_ip=2, conn_rate_per_ip=100, conn_burst_per_ip=100), clock
    )
    assert guard.try_acquire("a") is None
    assert guard.try_acquire("a") is None
    assert guard.try_acquire("a") == "max_connections_per_ip"
    assert guard.try_acquire("b") is None
    assert guard.try_acquire("c") == "max_connections"
    guard.release("a")
    assert guard.active_for("a") == 1
    assert guard.try_acquire("c") is None
    rate_guard = ConnectionGuard(LimitsConfig(conn_rate_per_ip=0.1, conn_burst_per_ip=1), clock)
    assert rate_guard.try_acquire("x") is None
    rate_guard.release("x")
    assert rate_guard.try_acquire("x") == "conn_rate"


def test_payload_store_inert_dedup_and_quota(tmp_path: Path) -> None:
    store = PayloadStore(tmp_path, max_bytes=10, total_max_bytes=10_000)
    first = store.store(b"0123456789ABCDEF")
    assert first.truncated and first.stored and first.size == 10
    blob = tmp_path / first.filename  # type: ignore[operator]
    assert gzip.decompress(blob.read_bytes()) == b"0123456789"
    again = store.store(b"0123456789")
    assert again.sha256 == first.sha256 and again.stored
    tiny = PayloadStore(tmp_path / "q", total_max_bytes=1)
    assert tiny.store(b"data").stored is False
    off = PayloadStore(tmp_path / "off", enabled=False)
    assert off.store(b"data").stored is False and not (tmp_path / "off").exists()
    assert PayloadStore(tmp_path).used_bytes > 0


def test_login_policy() -> None:
    policy = LoginPolicy(0.0, 0, ["root:toor"])
    assert policy.decide("root", "toor", 0)
    assert not policy.decide("root", "other", 10)
    lucky = LoginPolicy(1.0, 2, rng=random.Random(1))
    assert not lucky.decide("admin", "x", 1)
    assert lucky.decide("admin", "x", 2)
    assert lucky.decide("admin", "x", 0)  # remembered pair stays valid
    assert not lucky.decide("", "x", 5)


def test_peer_address() -> None:
    assert peer_address(("::ffff:192.0.2.9", 5000, 0, 0)) == ("192.0.2.9", 5000)
    assert peer_address(None) == ("0.0.0.0", None)
    assert peer_address(("garbage", "x")) == ("0.0.0.0", None)


def test_hassh_parse_roundtrip() -> None:
    payload = build_kexinit("curve25519-sha256", "aes128-ctr", "hmac-sha2-256", "none")
    kex = parse_kexinit(payload)
    assert kex.hassh_algorithms == "curve25519-sha256;aes128-ctr;hmac-sha2-256;none"
    assert kex.hassh == hassh_from_algorithms(kex.hassh_algorithms)
    assert parse_kexinit(payload[1:]).hassh == kex.hassh  # without message byte


@pytest.mark.parametrize("payload", [b"", b"\x14" + b"\x00" * 16 + struct.pack(">I", 999_999), b"\x14" + b"\x00" * 10])
def test_hassh_rejects_malformed(payload: bytes) -> None:
    with pytest.raises(ValueError):
        parse_kexinit(payload)


def test_hassh_rejects_binary_namelist() -> None:
    body = b"\x14" + b"\x00" * 16 + struct.pack(">I", 2) + b"\x00\x01"
    with pytest.raises(ValueError):
        parse_kexinit(body)


def test_telnet_decoder_strips_negotiation() -> None:
    dec = TelnetDecoder()
    stream = (
        bytes([IAC, WILL, 1, IAC, DO, 3]) + b"ro" + bytes([IAC, SB, 31, 0, 80, IAC, SE]) + b"ot" + bytes([IAC, IAC])
    )
    assert dec.feed(stream[:5]) + dec.feed(stream[5:]) == b"root\xff"
    long_sb = bytes([IAC, SB]) + b"x" * 2000 + b"ok"
    assert dec.feed(long_sb).endswith(b"ok")


def test_login_policy_counts_failures_per_ip_across_connections() -> None:
    policy = LoginPolicy(1.0, 2, rng=random.Random(3))
    # one password per connection (failed_so_far always 0), as many bots do
    assert not policy.decide("root", "a", 0, ip="192.0.2.1")
    assert not policy.decide("root", "b", 0, ip="192.0.2.1")
    assert policy.decide("root", "c", 0, ip="192.0.2.1")
    assert not policy.decide("root", "d", 0, ip="192.0.2.2")  # other IPs keep their own count
    tiny = LoginPolicy(0.0, 0, max_remembered=2)
    for i in range(5):
        tiny.decide("u", "p", 0, ip=f"192.0.2.{i}")
    assert len(tiny._ip_failures) == 2

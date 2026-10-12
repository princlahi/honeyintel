"""Normalisation and streaming ingest: malformed lines, resume, rotation, gzip, Cowrie, locks."""

from __future__ import annotations

import gzip
import json
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from honeyintel.engine.db import is_lock_error, make_engine, ts_param, with_retry
from honeyintel.engine.ingest import Ingestor, discover_files, ingest_logs
from honeyintel.engine.normalize import NormalizationError, normalize_record, parse_timestamp
from tests.conftest import BASE, Builder, make_cfg, write_jsonl


def sample(n: int = 5) -> list[dict]:
    b = Builder()
    b.logins("192.0.2.1", [("root", f"p{i}") for i in range(n)], BASE)
    return b.events


def count(engine) -> int:  # type: ignore[no-untyped-def]
    with engine.connect() as conn:
        return int(conn.execute(text("SELECT COUNT(*) FROM events")).scalar_one())


# --------------------------------------------------------------------------- normalisation


def test_normalize_native_promotes_fields() -> None:
    ev = sample(1)[2]  # auth.attempt
    row = normalize_record(ev)
    assert row is not None
    assert (row["username"], row["password"], row["auth_method"], row["auth_success"]) == (
        "root",
        "p0",
        "password",
        False,
    )
    assert row["ts"] == datetime(2026, 10, 1, 8, 0, 2)
    assert json.loads(row["payload"])["username"] == "root"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda e: e.pop("src_ip"), "missing"),
        (lambda e: e.update(src_ip="999.1.1.1"), "invalid src_ip"),
        (lambda e: e.update(event_type="bogus"), "unknown event_type"),
        (lambda e: e.update(sensor="ftp"), "unknown sensor"),
        (lambda e: e.update(timestamp="yesterday"), "invalid timestamp"),
        (lambda e: e.update(timestamp="1970-01-01T00:00:00Z"), "out of range"),
        (lambda e: e.update(payload=[1, 2]), "payload must be an object"),
    ],
)
def test_normalize_rejects(mutate, message: str) -> None:  # type: ignore[no-untyped-def]
    ev = sample(1)[2]
    mutate(ev)
    with pytest.raises(NormalizationError, match=message):
        normalize_record(ev)


def test_parse_timestamp_variants() -> None:
    assert parse_timestamp("2026-10-01T10:00:00+02:00") == datetime(2026, 10, 1, 8, 0)
    assert parse_timestamp("2026-10-01 08:00:00") == datetime(2026, 10, 1, 8, 0)
    assert parse_timestamp(1790000000) == parse_timestamp(1790000000000)
    for bad in (True, None, 10**20):
        with pytest.raises(NormalizationError):
            parse_timestamp(bad)
    with pytest.raises(NormalizationError):
        normalize_record("not a dict")


def test_http_and_other_promotions() -> None:
    b = Builder()
    b.http("192.0.2.2", "/index.html", BASE, status=200)
    b.add("192.0.2.2", "ssh", "client.kex", BASE, "s", 22, hassh="abc", hassh_algorithms="x")
    b.add("192.0.2.2", "ssh", "client.version", BASE, "s", 22, client_version="SSH-2.0-X")
    b.add(
        "192.0.2.2",
        "ssh",
        "payload.capture",
        BASE,
        "s",
        22,
        sha256="f" * 64,
        size=3,
        source="t",
        url="http://example.com/a",
    )
    b.add("192.0.2.2", "ssh", "shell.command", BASE, "s", 22, command="echo see http://example.com/b")
    rows = [normalize_record(e) for e in b.events]
    http = rows[1]
    assert (http["http_method"], http["http_path"], http["http_status"]) == ("GET", "/index.html", 200)
    assert rows[3]["hassh"] == "abc" and rows[4]["client_version"] == "SSH-2.0-X"
    assert rows[5]["sha256"] == "f" * 64 and json.loads(rows[5]["urls"]) == ["http://example.com/a"]
    assert json.loads(rows[6]["urls"]) == ["http://example.com/b"]


def test_cowrie_mapping() -> None:
    base = {
        "src_ip": "192.0.2.9",
        "src_port": 4444,
        "dst_port": 2222,
        "session": "abc",
        "sensor": "cw1",
        "timestamp": "2026-10-01T08:00:00.000000Z",
    }
    login = normalize_record({**base, "eventid": "cowrie.login.failed", "username": "root", "password": "x"})
    assert login["event_type"] == "auth.attempt" and login["event_id"].startswith("cw-")
    ok = normalize_record(
        {**base, "eventid": "cowrie.login.success", "username": "root", "password": "y", "protocol": "telnet"}
    )
    assert ok["auth_success"] is True and ok["sensor"] == "telnet"
    cmd = normalize_record({**base, "eventid": "cowrie.command.input", "input": "uname -a"})
    assert cmd["command"] == "uname -a"
    kex = normalize_record({**base, "eventid": "cowrie.client.kex", "hassh": "h" * 32, "hasshAlgorithms": "a;b"})
    assert kex["hassh"] == "h" * 32
    for eid, extra in (
        ("cowrie.session.connect", {}),
        ("cowrie.session.closed", {"duration": 3}),
        ("cowrie.client.version", {"version": "SSH-2.0-Go"}),
        ("cowrie.direct-tcpip.request", {"dst_ip": "example.com", "dst_port": 25}),
        ("cowrie.session.file_download", {"shasum": "a" * 64, "url": "http://example.com/f"}),
    ):
        assert normalize_record({**base, "eventid": eid, **extra}) is not None
    assert normalize_record({**base, "eventid": "cowrie.log.closed"}) is None
    with pytest.raises(NormalizationError):
        normalize_record({"eventid": "cowrie.login.failed"})
    assert (
        login["event_id"]
        == normalize_record({**base, "eventid": "cowrie.login.failed", "username": "root", "password": "x"})["event_id"]
    )


# --------------------------------------------------------------------------- ingest


def test_ingest_is_idempotent_and_incremental(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    engine = make_engine(cfg.db_path)
    log = write_jsonl(cfg.log_dir / "events.jsonl", sample(5))
    first = ingest_logs(engine, cfg)
    assert first.inserted == count(engine) == len(sample(5))
    second = ingest_logs(engine, cfg)
    assert second.files_skipped == 1 and second.inserted == 0
    more = Builder()
    more.logins("192.0.2.99", [("a", "b")], BASE)
    with log.open("a", encoding="utf-8") as fh:
        fh.write("".join(json.dumps({**e, "event_id": "new" + e["event_id"]}) + "\n" for e in more.events))
    third = ingest_logs(engine, cfg)
    assert third.inserted == len(more.events) and third.lines == len(more.events)


def test_ingest_handles_malformed_partial_and_oversized(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path, engine={"max_line_bytes": 2000, "ingest_batch_size": 2})
    engine = make_engine(cfg.db_path)
    good = sample(3)
    lines = [
        json.dumps(good[0]),
        "{not json",
        json.dumps({"event_type": "auth.attempt"}),
        "",
        "x" * 5000,
        *(json.dumps(e) for e in good[1:]),
    ]
    path = cfg.log_dir / "events.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text("\n".join(lines) + "\n" + '{"partial": tr', encoding="utf-8")
    stats = ingest_logs(engine, cfg)
    assert stats.inserted == len(good)
    assert stats.malformed == 3
    quarantine = list(cfg.resolve("quarantine").glob("*.jsonl"))
    assert quarantine and "invalid JSON" in quarantine[0].read_text()
    # complete the partial line: it is picked up on the next run
    with path.open("a", encoding="utf-8") as fh:
        fh.write("ue}\n")
    assert ingest_logs(engine, cfg).malformed == 1


def test_ingest_gzip_rotation_and_discovery(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    engine = make_engine(cfg.db_path)
    events = sample(6)
    gz = cfg.log_dir / "events-20261001.jsonl.gz"
    gz.parent.mkdir(parents=True)
    gz.write_bytes(gzip.compress("".join(json.dumps(e) + "\n" for e in events[:4]).encode()))
    active = write_jsonl(cfg.log_dir / "events.jsonl", events[4:])
    assert discover_files(cfg.log_dir) == [gz, active]
    assert ingest_logs(engine, cfg).inserted == len(events)
    assert ingest_logs(engine, cfg).files_skipped == 2
    # rotation: active file replaced with different content -> offset reset
    write_jsonl(active, [{**e, "event_id": "rot" + e["event_id"]} for e in events[:2]])
    assert ingest_logs(engine, cfg).inserted == 2
    assert ingest_logs(engine, cfg, gz).files_skipped == 1
    with pytest.raises(FileNotFoundError):
        Ingestor(engine, cfg).ingest(tmp_path / "missing")


def test_with_retry_on_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("time.sleep", lambda s: None)
    calls = {"n": 0}

    def flaky() -> str:
        calls["n"] += 1
        if calls["n"] < 3:
            raise OperationalError("INSERT", {}, Exception("database is locked"))
        return "ok"

    assert with_retry(flaky, retries=5, base_delay=0.0) == "ok"
    assert calls["n"] == 3
    with pytest.raises(OperationalError):
        with_retry(lambda: (_ for _ in ()).throw(OperationalError("x", {}, Exception("no such table"))), retries=3)
    always = OperationalError("x", {}, Exception("database is locked"))
    with pytest.raises(OperationalError):
        with_retry(lambda: (_ for _ in ()).throw(always), retries=2, base_delay=0.0)
    assert is_lock_error(always) and not is_lock_error(ValueError("locked"))


def test_concurrent_writer_lock_is_survived(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path, engine={"lock_retries": 6, "lock_base_delay_s": 0.05})
    engine = make_engine(cfg.db_path)
    write_jsonl(cfg.log_dir / "events.jsonl", sample(3))
    ingest_logs(engine, cfg)
    import sqlite3
    import threading

    blocker = sqlite3.connect(cfg.db_path, timeout=0, check_same_thread=False)
    blocker.execute("BEGIN EXCLUSIVE")
    threading.Timer(0.3, blocker.rollback).start()
    write_jsonl(cfg.log_dir / "events2.jsonl", [{**e, "event_id": "z" + e["event_id"]} for e in sample(3)])
    fast = make_engine(cfg.db_path)
    assert ingest_logs(fast, cfg).inserted == len(sample(3))
    blocker.close()


def test_readonly_engine_and_ts_param(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    write_jsonl(cfg.log_dir / "events.jsonl", sample(2))
    ingest_logs(make_engine(cfg.db_path), cfg)
    ro = make_engine(cfg.db_path, readonly=True)
    assert count(ro) == len(sample(2))
    with pytest.raises(OperationalError), ro.begin() as conn:
        conn.execute(text("DELETE FROM events"))
    assert ts_param(datetime(2026, 1, 2, 3, 4, 5)) == "2026-01-02 03:04:05.000000"
    assert ts_param(None) is None

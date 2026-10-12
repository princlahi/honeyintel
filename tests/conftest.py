"""Shared fixtures.

The fixture dataset is built from documentation addresses (RFC 5737) and
benign behaviour only: login attempts with placeholder passwords, simple
system commands and plain page requests. It is enough to exercise ingestion,
sessions, the credential / recon / discovery / honeytoken rules, ML,
reporting and exports.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from honeyintel.config import AppConfig, config_from_dict
from honeyintel.schema import make_event

BASE = datetime(2026, 10, 1, 8, 0, 0)
HONEYTOKEN = "tok-Example-123"


def make_cfg(tmp_path: Path, **overrides: Any) -> AppConfig:
    data: dict[str, Any] = {
        "data_dir": str(tmp_path / "data"),
        "engine": {"ml": {"min_samples": 10, "min_cluster_size": 3}},
        "sensors": {"http": {"honeytoken_password": HONEYTOKEN}},
    }
    for key, value in overrides.items():
        data[key] = value
    return config_from_dict(data)


@pytest.fixture
def cfg(tmp_path: Path) -> AppConfig:
    return make_cfg(tmp_path)


class Builder:
    """Build native-schema events with increasing timestamps."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self._n = 0

    def add(
        self, ip: str, sensor: str, event_type: str, at: datetime, session: str, dst_port: int, **payload: Any
    ) -> None:
        self._n += 1
        self.events.append(
            make_event(
                sensor=sensor,
                event_type=event_type,
                session_id=session,
                src_ip=ip,
                src_port=40000 + self._n % 20000,
                dst_port=dst_port,
                sensor_id="hp-test",
                timestamp=at,
                event_id=f"evt{self._n:06d}",
                **payload,
            )
        )

    def logins(
        self,
        ip: str,
        pairs: list[tuple[str, str]],
        start: datetime,
        sensor: str = "ssh",
        step: float = 2.0,
        success_last: bool = False,
        client: str | None = "SSH-2.0-OpenSSH_9.0",
        hassh: str | None = None,
    ) -> datetime:
        port = {"ssh": 22, "telnet": 23}[sensor]
        t = start
        for chunk_start in range(0, len(pairs), 5):
            sess = f"{ip}-c{chunk_start}"
            self.add(ip, sensor, "connection.open", t, sess, port)
            if sensor == "ssh" and client:
                self.add(ip, sensor, "client.version", t, sess, port, client_version=client)
            if sensor == "ssh" and hassh:
                self.add(ip, sensor, "client.kex", t, sess, port, hassh=hassh, hassh_algorithms="a;b;c;none")
            for i, (user, pw) in enumerate(pairs[chunk_start : chunk_start + 5]):
                t += timedelta(seconds=step)
                ok = success_last and chunk_start + i == len(pairs) - 1
                self.add(
                    ip,
                    sensor,
                    "auth.attempt",
                    t,
                    sess,
                    port,
                    username=user,
                    password=pw,
                    method="password" if sensor == "ssh" else "telnet",
                    success=ok,
                )
            self.add(ip, sensor, "connection.close", t, sess, port, duration_s=5.0, reason="client_closed")
        return t

    def commands(self, ip: str, lines: list[str], start: datetime, gap: float = 3.0) -> datetime:
        t = start
        sess = f"{ip}-shell"
        for line in lines:
            t += timedelta(seconds=gap)
            self.add(
                ip,
                "ssh",
                "shell.command",
                t,
                sess,
                22,
                command=line,
                programs=line.split()[:1],
                known=True,
                urls=[],
                exec=False,
            )
        return t

    def http(
        self,
        ip: str,
        path: str,
        at: datetime,
        status: int = 404,
        ua: str = "Mozilla/5.0 (X11; Linux x86_64)",
        method: str = "GET",
        **extra: Any,
    ) -> None:
        sess = f"{ip}-h{path}-{at.timestamp()}"
        self.add(ip, "http", "connection.open", at, sess, 80)
        self.add(
            ip,
            "http",
            "http.request",
            at,
            sess,
            80,
            method=method,
            path=path,
            query="",
            version="HTTP/1.1",
            headers={"host": "portal", "user-agent": ua},
            user_agent=ua,
            body="",
            body_size=0,
            body_sha256=None,
            body_truncated=False,
            status=status,
            route="not_found" if status == 404 else "landing",
            **extra,
        )
        self.add(ip, "http", "connection.close", at, sess, 80, duration_s=0.01, reason="served")

    def scan(self, ip: str, at: datetime, ports: tuple[int, ...] = (22, 80, 23)) -> None:
        for k, port in enumerate(ports):
            sensor = {22: "ssh", 80: "http", 23: "telnet"}[port]
            sess = f"{ip}-scan{k}"
            self.add(ip, sensor, "connection.open", at + timedelta(seconds=k), sess, port)
            self.add(
                ip,
                sensor,
                "connection.close",
                at + timedelta(seconds=k),
                sess,
                port,
                duration_s=0.1,
                reason="client_closed",
            )


def build_dataset() -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Benign-content dataset plus its ground-truth labels."""
    b = Builder()
    labels: dict[str, list[str]] = {}
    t = BASE
    # password guessing: one account, many placeholder passwords
    for i in range(8):
        ip = f"192.0.2.{10 + i}"
        b.logins(
            ip,
            [("root", f"pw{n}") for n in range(15 + i)],
            t + timedelta(minutes=7 * i),
            hassh="hassh-tool-a",
            client="SSH-2.0-Go",
        )
        labels[ip] = ["bruteforce", "known_bot"]
    # password spraying: many accounts, one password
    for i in range(3):
        ip = f"192.0.2.{40 + i}"
        b.logins(ip, [(f"user{n:02d}", "Season123") for n in range(12)], t + timedelta(hours=2, minutes=9 * i))
        labels[ip] = ["password_spraying"]
    # credential stuffing: distinct pairs
    for i in range(3):
        ip = f"192.0.2.{50 + i}"
        b.logins(ip, [(f"name{n:02d}", f"secret{n:02d}x") for n in range(12)], t + timedelta(hours=3, minutes=11 * i))
        labels[ip] = ["credential_stuffing"]
    # distributed spraying: 3 IPs split a username list, same password
    for i in range(3):
        ip = f"198.51.100.{10 + i}"
        b.logins(ip, [(f"acct{5 * i + n:02d}", "Shared!1") for n in range(5)], t + timedelta(hours=4, minutes=3 * i))
        labels[ip] = ["password_spraying"]
    # connection-only scanners
    for i in range(4):
        ip = f"198.51.100.{30 + i}"
        b.scan(ip, t + timedelta(hours=5, minutes=i))
        labels[ip] = ["recon"]
    # web content listing (many 404s)
    for i in range(2):
        ip = f"198.51.100.{40 + i}"
        for n in range(20):
            b.http(ip, f"/page{n}", t + timedelta(hours=6, minutes=i, seconds=n))
        labels[ip] = ["recon"]
    # research scanner identity
    ip = "198.51.100.60"
    b.http(
        ip,
        "/",
        t + timedelta(hours=7),
        status=200,
        ua="Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)",
    )
    labels[ip] = ["known_bot"]
    # honeytoken: fetched by one IP, replayed by another
    fetcher, user = "203.0.113.10", "203.0.113.11"
    b.http(fetcher, "/.env", t + timedelta(hours=8), status=200, ua="python-requests/2.31.0", honeytoken=HONEYTOKEN)
    b.logins(user, [("root", HONEYTOKEN)], t + timedelta(hours=8, minutes=30))
    labels[fetcher] = ["recon", "honeytoken"]
    labels[user] = ["honeytoken"]
    # logged-in sessions with host discovery
    for i in range(2):
        ip = f"203.0.113.{20 + i}"
        end = b.logins(
            ip, [("admin", "admin"), ("admin", "admin123")], t + timedelta(hours=9, minutes=20 * i), success_last=True
        )
        b.commands(ip, ["uname -a", "whoami", "cat /proc/cpuinfo", "ps aux", "ifconfig", "ls -la"], end, gap=7 + 5 * i)
        labels[ip] = ["discovery"]
    # port-forward request
    ip = "203.0.113.30"
    b.logins(ip, [("svc", "svc")], t + timedelta(hours=10), success_last=True)
    b.add(
        ip,
        "ssh",
        "ssh.forward_request",
        t + timedelta(hours=10, seconds=9),
        f"{ip}-c0",
        22,
        kind="direct-tcpip",
        dest_host="mail.example.com",
        dest_port=25,
    )
    labels[ip] = ["proxy_abuse"]
    # low-volume noise
    for i in range(6):
        ip = f"203.0.113.{40 + i}"
        b.logins(ip, [("root", "123456")], t + timedelta(hours=11, minutes=i))
        labels[ip] = []
    return b.events, labels


def write_jsonl(path: Path, events: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    return path


@pytest.fixture
def dataset() -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    return build_dataset()


@pytest.fixture
def loaded(cfg: AppConfig, dataset: tuple[list[dict[str, Any]], dict[str, list[str]]]):  # type: ignore[no-untyped-def]
    """Engine with the fixture dataset ingested and detection run."""
    from honeyintel.engine.db import make_engine
    from honeyintel.engine.detect import run_detection
    from honeyintel.engine.ingest import ingest_logs

    events, _ = dataset
    write_jsonl(cfg.log_dir / "events.jsonl", events)
    engine = make_engine(cfg.db_path)
    ingest_logs(engine, cfg)
    summary = run_detection(engine, cfg)
    yield engine, summary
    engine.dispose()

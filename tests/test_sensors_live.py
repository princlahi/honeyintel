"""Sensors driven by real clients over loopback (127.0.0.1, ephemeral ports)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from honeyintel.config import AppConfig, config_from_dict
from honeyintel.sensors.runner import build_sensors, check_health, heartbeat_path, run_sensors
from honeyintel.sensors.web import (
    HTTPRequest,
    ProtocolError,
    SiteContent,
    basic_auth,
    extract_credentials,
    load_honeytoken,
    read_request,
    render,
    route,
)

pytestmark = pytest.mark.network


def live_cfg(tmp_path: Path, **sensor_overrides: Any) -> AppConfig:
    sensors: dict[str, Any] = {
        "ssh": {
            "port": 0,
            "bind": "127.0.0.1",
            "accepted_credentials": ["root:toor"],
            "login_success_rate": 0.0,
            "max_auth_attempts": 3,
        },
        "http": {"port": 0, "bind": "127.0.0.1", "honeytoken_password": "tok-live", "read_timeout_s": 2},
        "telnet": {"port": 0, "bind": "127.0.0.1", "accepted_credentials": ["admin:admin"], "login_success_rate": 0.0},
        "shell": {"idle_timeout_s": 5},
    }
    sensors.update(sensor_overrides)
    return config_from_dict({"data_dir": str(tmp_path), "sensors": sensors})


def run_with_sensors(cfg: AppConfig, scenario: Callable[[dict[str, int]], Awaitable[None]]) -> list[dict[str, Any]]:
    async def main() -> None:
        stop = asyncio.Event()
        ready: asyncio.Future[list[Any]] = asyncio.get_running_loop().create_future()
        task = asyncio.create_task(run_sensors(cfg, stop_event=stop, on_ready=ready.set_result))
        sensors = await asyncio.wait_for(ready, 30)
        try:
            await scenario({s.name: s.bound_port for s in sensors})
            await asyncio.sleep(0.3)
        finally:
            stop.set()
            await task

    asyncio.run(main())
    path = cfg.log_dir / "events.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def of_type(events: list[dict[str, Any]], sensor: str, event_type: str) -> list[dict[str, Any]]:
    return [e for e in events if e["sensor"] == sensor and e["event_type"] == event_type]


def test_ssh_end_to_end(tmp_path: Path) -> None:
    cfg = live_cfg(tmp_path)

    async def scenario(ports: dict[str, int]) -> None:
        with pytest.raises(asyncssh.PermissionDenied):
            async with asyncssh.connect(
                "127.0.0.1", ports["ssh"], username="root", password="wrong", known_hosts=None, client_keys=None
            ):
                pass
        async with asyncssh.connect(
            "127.0.0.1", ports["ssh"], username="root", password="toor", known_hosts=None, client_keys=None
        ) as conn:
            result = await conn.run("uname -a; echo $HOME", check=False)
            assert "Linux" in str(result.stdout) and "/root" in str(result.stdout)
            proc = await conn.create_process(term_type="xterm")
            proc.stdin.write("whoami\n\ncat /etc/hostname\nexit\n")
            output = await asyncio.wait_for(proc.stdout.read(), 10)
            assert "root" in output and "logout" in output
            with pytest.raises(asyncssh.ChannelOpenError):
                await conn.open_connection("mail.example.com", 25)

    events = run_with_sensors(cfg, scenario)
    auths = of_type(events, "ssh", "auth.attempt")
    assert [(a["payload"]["password"], a["payload"]["success"]) for a in auths] == [("wrong", False), ("toor", True)]
    assert of_type(events, "ssh", "client.version")[0]["payload"]["client_version"].startswith("SSH-2.0-")
    assert len(of_type(events, "ssh", "client.kex")[0]["payload"]["hassh"]) == 32
    commands = [c["payload"]["command"] for c in of_type(events, "ssh", "shell.command")]
    assert commands == ["uname -a; echo $HOME", "whoami", "cat /etc/hostname", "exit"]
    assert of_type(events, "ssh", "shell.command")[0]["payload"]["exec"] is True
    assert of_type(events, "ssh", "ssh.forward_request")[0]["payload"]["dest_port"] == 25
    assert len(of_type(events, "ssh", "connection.close")) == 2
    assert (tmp_path / "state" / "ssh_host_ed25519_key").exists()


def test_ssh_public_key_attempt_logged(tmp_path: Path) -> None:
    cfg = live_cfg(tmp_path)
    key = asyncssh.generate_private_key("ssh-ed25519")

    async def scenario(ports: dict[str, int]) -> None:
        with pytest.raises(asyncssh.PermissionDenied):
            async with asyncssh.connect(
                "127.0.0.1", ports["ssh"], username="git", client_keys=[key], known_hosts=None, password=None
            ):
                pass

    events = run_with_sensors(cfg, scenario)
    keyed = [a for a in of_type(events, "ssh", "auth.attempt") if a["payload"]["method"] == "publickey"]
    assert keyed and keyed[0]["payload"]["key_fingerprint"].startswith("SHA256:")


def test_telnet_end_to_end(tmp_path: Path) -> None:
    cfg = live_cfg(tmp_path)

    async def scenario(ports: dict[str, int]) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", ports["telnet"])
        banner = await reader.readuntil(b"login: ")
        assert banner.startswith(b"\xff\xfb\x01")
        writer.write(b"root\r\n")
        await reader.readuntil(b"Password: ")
        writer.write(b"nope\r\n")
        await reader.readuntil(b"login: ")
        writer.write(b"admin\r\nadmin\r\n")
        await reader.readuntil(b"$ ")
        writer.write(b"echo hello\r\nexit\r\n")
        rest = await asyncio.wait_for(reader.read(), 5)
        assert b"hello" in rest and b"logout" in rest
        writer.close()

    events = run_with_sensors(cfg, scenario)
    assert [(a["payload"]["username"], a["payload"]["success"]) for a in of_type(events, "telnet", "auth.attempt")] == [
        ("root", False),
        ("admin", True),
    ]
    assert [c["payload"]["command"] for c in of_type(events, "telnet", "shell.command")] == ["echo hello", "exit"]
    assert of_type(events, "telnet", "connection.close")[0]["payload"]["reason"] == "logout"


async def _http(port: int, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return data


def test_http_end_to_end(tmp_path: Path) -> None:
    cfg = live_cfg(tmp_path)

    async def scenario(ports: dict[str, int]) -> None:
        p = ports["http"]
        assert b"200 OK" in await _http(p, b"GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: unit-test\r\n\r\n")
        env = await _http(p, b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b"DB_PASSWORD=tok-live" in env
        body = b"log=admin&pwd=letmein"
        login = await _http(
            p,
            b"POST /wp-login.php HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s"
            % (len(body), body),
        )
        assert b"is incorrect" in login
        assert b"401" in await _http(p, b"GET /admin HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n")
        assert b"404" in await _http(p, b"GET /missing HTTP/1.1\r\n\r\n")
        assert await _http(p, b"\x16\x03\x01\x00\x10binary") == b""
        assert b"431" in await _http(p, b"GET / HTTP/1.1\r\n" + b"X-A: " + b"a" * 20000 + b"\r\n\r\n")
        head = await _http(p, b"HEAD / HTTP/1.1\r\n\r\n")
        assert head.endswith(b"\r\n\r\n")

    events = run_with_sensors(cfg, scenario)
    reqs = of_type(events, "http", "http.request")
    assert [r["payload"]["route"] for r in reqs] == [
        "landing",
        "dotenv",
        "wp_login",
        "admin_basic",
        "not_found",
        "landing",
    ]
    assert reqs[1]["payload"]["honeytoken"] == "tok-live"
    creds = [(a["payload"]["username"], a["payload"]["method"]) for a in of_type(events, "http", "auth.attempt")]
    assert creds == [("admin", "http-form"), ("user", "http-basic")]
    errors = [e["payload"]["error"] for e in of_type(events, "http", "protocol.error")]
    assert errors == ["tls_client_hello", "header_too_long"]


def test_connection_limits_emit_ratelimit(tmp_path: Path) -> None:
    cfg = live_cfg(tmp_path)
    cfg.sensors.limits.max_connections_per_ip = 1

    async def scenario(ports: dict[str, int]) -> None:
        r1, w1 = await asyncio.open_connection("127.0.0.1", ports["telnet"])
        await r1.readuntil(b"login: ")
        r2, w2 = await asyncio.open_connection("127.0.0.1", ports["telnet"])
        assert await asyncio.wait_for(r2.read(), 5) == b""
        w1.close()
        w2.close()

    events = run_with_sensors(cfg, scenario)
    limited = of_type(events, "telnet", "sensor.ratelimit")
    assert limited and limited[0]["payload"]["reason"] == "max_connections_per_ip"


def test_runner_selection_and_heartbeat(tmp_path: Path) -> None:
    cfg = live_cfg(tmp_path)
    from honeyintel.sensors.eventlog import EventLog
    from honeyintel.sensors.payloads import PayloadStore

    names = [s.name for s in build_sensors(cfg, EventLog(tmp_path / "l"), PayloadStore(tmp_path / "p"), {"http"})]
    assert names == ["http"]
    assert not check_health(cfg)
    heartbeat_path(cfg).parent.mkdir(parents=True, exist_ok=True)
    heartbeat_path(cfg).write_text("1")
    assert check_health(cfg)
    cfg.sensors.ssh.enabled = cfg.sensors.http.enabled = cfg.sensors.telnet.enabled = False
    with pytest.raises(RuntimeError):
        asyncio.run(run_sensors(cfg))


# --------------------------------------------------------------------------- HTTP parser / router units


def parse(raw: bytes, max_header: int = 4096, max_body: int = 64) -> HTTPRequest:
    async def go() -> HTTPRequest:
        reader = asyncio.StreamReader(limit=max_header)
        reader.feed_data(raw)
        reader.feed_eof()
        return await read_request(reader, max_header, 20, max_body)

    return asyncio.run(go())


def test_parse_basic_and_bodies() -> None:
    req = parse(b"GET /a/b?x=1 HTTP/1.1\r\nHost: h\r\nX-Dup: 1\r\nX-Dup: 2\r\nbadline\r\n\r\n")
    assert (req.method, req.path, req.query) == ("GET", "/a/b", "x=1")
    assert req.headers["x-dup"] == "1, 2"
    post = parse(b"POST /login HTTP/1.1\r\nContent-Length: 100\r\n\r\n" + b"a" * 100)
    assert len(post.body) == 64 and post.body_truncated
    chunked = parse(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n")
    assert chunked.body == b"helloabc" and not chunked.body_truncated
    big_chunk = parse(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n100\r\n" + b"z" * 256 + b"\r\n0\r\n\r\n")
    assert big_chunk.body_truncated and len(big_chunk.body) == 64
    old = parse(b"GET /\r\n")
    assert old.version == "HTTP/0.9"
    star = parse(b"OPTIONS * HTTP/1.1\r\n\r\n")
    assert star.path == "*"


@pytest.mark.parametrize(
    ("raw", "kind"),
    [
        (b"\x16\x03\x01garbage", "tls_client_hello"),
        (b"SSH-2.0-OpenSSH_9.0\r\n", "ssh_banner"),
        (b"NOT A REQUEST AT ALL\r\n", "malformed_request"),
        (b"GET / HTTP/1.1\r\nContent-Length: abc\r\n\r\n", "bad_content_length"),
        (b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "bad_chunk_size"),
        (b"GET / HTTP/1.1\r\n" + b"".join(b"H%d: v\r\n" % i for i in range(30)) + b"\r\n", "too_many_headers"),
        (b"\x00\x01\x02", "binary_protocol"),
    ],
)
def test_parse_errors(raw: bytes, kind: str) -> None:
    with pytest.raises(ProtocolError) as exc:
        parse(raw)
    assert exc.value.kind == kind


def test_credentials_and_basic_auth() -> None:
    form = HTTPRequest(
        "POST",
        "/login",
        "/login",
        "",
        "HTTP/1.1",
        {"content-type": "application/x-www-form-urlencoded"},
        b"username=bob&password=pw1",
    )
    assert extract_credentials(form) == ("bob", "pw1")
    js = HTTPRequest(
        "POST",
        "/login",
        "/login",
        "",
        "HTTP/1.1",
        {"content-type": "application/json"},
        b'{"email": "a@example.com", "pass": "x"}',
    )
    assert extract_credentials(js) == ("a@example.com", "x")
    assert extract_credentials(HTTPRequest("POST", "/", "/", "", "HTTP/1.1", {}, b"nothing=here")) is None
    assert basic_auth("Basic dXNlcjpwYXNz") == ("user", "pass")
    assert basic_auth("Bearer abc") is None
    assert basic_auth("Basic !!!") in (None, ("", ""))


def test_router_and_render(tmp_path: Path) -> None:
    site = SiteContent("Portal", "Apache", "tok")

    def r(method: str, target: str, body: bytes = b"") -> Any:
        path = target.split("?")[0]
        return route(HTTPRequest(method, target, path, "", "HTTP/1.1", {}, body), site)

    assert r("GET", "/").route == "landing"
    assert r("GET", "/wp-admin/").status == 302
    assert r("POST", "/phpmyadmin/index.php", b"pma_username=root&pma_password=x").credentials == (
        "root",
        "x",
        "http-form",
    )
    assert r("GET", "/.git/config").honeytoken == "tok"
    assert r("GET", "/robots.txt").status == 200
    assert r("GET", "http://example.com/").route == "proxy_probe"
    resp = r("GET", "/nothing")
    wire = render(resp, "Apache", head_only=False)
    assert wire.startswith(b"HTTP/1.1 404 Not Found") and b"Connection: close" in wire
    cfg = config_from_dict({"data_dir": str(tmp_path)})
    token = load_honeytoken(cfg)
    assert token == load_honeytoken(cfg)  # persisted and stable

"""Low-interaction fake SSH service built on asyncssh.

What is logged per connection: source IP/port, the client identification
string, the HASSH fingerprint of the client's KEXINIT, every password and
public-key authentication attempt, port-forwarding requests (always denied)
and - for the small fraction of logins that "succeed" - every line typed into
the fake shell.

Hardening: SFTP/SCP, agent and X11 forwarding are disabled, all TCP/Unix
forwarding is refused, reverse DNS is off (no outbound lookups), and every
session has idle/total timeouts and command/line caps.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
from pathlib import Path
from typing import Any

import asyncssh

from honeyintel.config import AppConfig
from honeyintel.logutil import get_logger
from honeyintel.schema import EventType
from honeyintel.sensors.auth import LoginPolicy
from honeyintel.sensors.base import BaseSensor, ConnectionContext
from honeyintel.sensors.eventlog import EventLog
from honeyintel.sensors.fakeshell import FakeShell
from honeyintel.sensors.hassh import parse_kexinit
from honeyintel.sensors.payloads import PayloadStore

log = get_logger(__name__)

_HOST_KEYS = (
    ("ssh-ed25519", "ssh_host_ed25519_key", {}),
    ("ecdsa-sha2-nistp256", "ssh_host_ecdsa_key", {}),
    ("ssh-rsa", "ssh_host_rsa_key", {"key_size": 3072}),
)


def load_or_create_host_keys(state_dir: Path) -> list[asyncssh.SSHKey]:
    """Load persistent host keys from ``state_dir``, generating missing ones.

    Stable host keys matter: a honeypot whose fingerprint changes on every
    restart is trivially recognisable.
    """
    state_dir.mkdir(parents=True, exist_ok=True)
    keys: list[asyncssh.SSHKey] = []
    for alg, filename, kwargs in _HOST_KEYS:
        path = state_dir / filename
        if path.exists():
            keys.append(asyncssh.read_private_key(str(path)))
            continue
        key = asyncssh.generate_private_key(alg, **kwargs)
        key.write_private_key(str(path))
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        keys.append(key)
    return keys


class _HoneypotSSHServer(asyncssh.SSHServer):
    """asyncssh callbacks for one connection; delegates to :class:`SSHSensor`."""

    def __init__(self, sensor: SSHSensor) -> None:
        self.sensor = sensor
        self.conn: asyncssh.SSHServerConnection | None = None
        self.ctx: ConnectionContext | None = None

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        self.ctx = self.sensor.on_connection_made(conn)

    def connection_lost(self, exc: Exception | None) -> None:
        if self.conn is not None and self.ctx is not None:
            self.sensor.on_connection_lost(self.conn, self.ctx, exc)

    def begin_auth(self, username: str) -> bool:
        if self.conn is not None and self.ctx is not None:
            self.sensor.log_fingerprints(self.conn, self.ctx)
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        if self.conn is None or self.ctx is None:
            return False
        return self.sensor.on_password(self.conn, self.ctx, username, password)

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        if self.conn is not None and self.ctx is not None:
            self.sensor.on_public_key(self.conn, self.ctx, username, key)
        return False

    def kbdint_auth_supported(self) -> bool:
        return False

    def auth_completed(self) -> None:
        if self.ctx is not None:
            self.ctx.logged_in = True

    def connection_requested(self, dest_host: str, dest_port: int, orig_host: str, orig_port: int) -> bool:
        if self.ctx is not None:
            self.sensor.on_forward(self.ctx, "direct-tcpip", dest_host, dest_port)
        return False

    def server_requested(self, listen_host: str, listen_port: int) -> bool:
        if self.ctx is not None:
            self.sensor.on_forward(self.ctx, "tcpip-forward", listen_host, listen_port)
        return False


class SSHSensor(BaseSensor):
    """Fake SSH service."""

    name = "ssh"

    def __init__(self, cfg: AppConfig, events: EventLog, payloads: PayloadStore) -> None:
        super().__init__(cfg, events, payloads)
        self.scfg = cfg.sensors.ssh
        self.policy = LoginPolicy(
            self.scfg.login_success_rate,
            self.scfg.min_failed_before_success,
            self.scfg.accepted_credentials,
        )
        self._acceptor: asyncssh.SSHAcceptor | None = None
        self._contexts: dict[int, ConnectionContext] = {}

    def advertised_port(self) -> int | None:
        return self.scfg.advertised_port or self.bound_port or self.scfg.port

    async def start(self) -> None:
        """Bind and start accepting connections."""
        keys = load_or_create_host_keys(self.cfg.resolve(self.cfg.sensors.state_dir))
        shell = self.cfg.sensors.shell
        self._acceptor = await asyncssh.listen(
            host=self.scfg.bind,
            port=self.scfg.port,
            server_factory=lambda: _HoneypotSSHServer(self),
            server_host_keys=keys,
            server_version=self.scfg.server_version,
            process_factory=self._handle_process,
            encoding="utf-8",
            errors="replace",
            line_editor=True,
            line_echo=True,
            max_line_length=shell.max_line_length,
            login_timeout=self.scfg.login_timeout_s,
            keepalive_interval=30,
            keepalive_count_max=3,
            rdns_lookup=False,
            x11_forwarding=False,
            agent_forwarding=False,
            allow_scp=False,
            sftp_factory=None,
            window=262_144,
            config=None,
            reuse_address=True,
        )
        self.bound_port = self._acceptor.get_port()
        log.info("ssh sensor listening", extra={"bind": self.scfg.bind, "port": self.bound_port})

    async def stop(self) -> None:
        """Stop accepting and close the listener."""
        if self._acceptor is not None:
            self._acceptor.close()
            await self._acceptor.wait_closed()
            self._acceptor = None

    # ------------------------------------------------------------------ connection callbacks

    def on_connection_made(self, conn: asyncssh.SSHServerConnection) -> ConnectionContext:
        ctx = self.new_context(conn.get_extra_info("peername"))
        if not self.admit(ctx):
            asyncio.get_running_loop().call_soon(conn.abort)
            return ctx
        self._contexts[id(conn)] = ctx
        return ctx

    def on_connection_lost(
        self, conn: asyncssh.SSHServerConnection, ctx: ConnectionContext, exc: Exception | None
    ) -> None:
        self._contexts.pop(id(conn), None)
        if not ctx.admitted:
            return
        self.log_fingerprints(conn, ctx)
        reason = "client_closed" if exc is None else type(exc).__name__
        self.finish(ctx, reason)

    def log_fingerprints(self, conn: asyncssh.SSHServerConnection, ctx: ConnectionContext) -> None:
        """Emit ``client.version`` and ``client.kex`` (HASSH) once per connection."""
        if not ctx.admitted:
            return
        if not ctx.version_logged:
            version = conn.get_extra_info("client_version")
            if version:
                ctx.version_logged = True
                self.emit(ctx, EventType.CLIENT_VERSION, client_version=str(version)[:255])
        if not ctx.kex_logged:
            # asyncssh keeps the client's raw KEXINIT for the exchange hash; this is a
            # private attribute, so degrade gracefully if a future release renames it.
            raw = getattr(conn, "_client_kexinit", b"")
            if raw:
                ctx.kex_logged = True
                try:
                    kex = parse_kexinit(bytes(raw))
                except ValueError:
                    return
                self.emit(ctx, EventType.CLIENT_KEX, hassh=kex.hassh, hassh_algorithms=kex.hassh_algorithms[:2048])

    def on_password(
        self, conn: asyncssh.SSHServerConnection, ctx: ConnectionContext, username: str, password: str
    ) -> bool:
        ctx.auth_attempts += 1
        success = self.policy.decide(username, password, ctx.failed_logins, ctx.src_ip)
        if success:
            ctx.username = username
        else:
            ctx.failed_logins += 1
        self.emit(
            ctx,
            EventType.AUTH_ATTEMPT,
            username=username[:256],
            password=password[:256],
            method="password",
            success=success,
        )
        if not success and ctx.auth_attempts >= self.scfg.max_auth_attempts:
            asyncio.get_running_loop().call_soon(conn.close)
        return success

    def on_public_key(
        self, conn: asyncssh.SSHServerConnection, ctx: ConnectionContext, username: str, key: asyncssh.SSHKey
    ) -> None:
        ctx.auth_attempts += 1
        try:
            fingerprint = key.get_fingerprint("sha256")
            key_type = key.get_algorithm()
        except (ValueError, AttributeError):  # pragma: no cover - defensive
            fingerprint, key_type = None, None
        self.emit(
            ctx,
            EventType.AUTH_ATTEMPT,
            username=username[:256],
            password=None,
            method="publickey",
            success=False,
            key_type=key_type,
            key_fingerprint=fingerprint,
        )
        if ctx.auth_attempts >= self.scfg.max_auth_attempts:
            asyncio.get_running_loop().call_soon(conn.close)

    def on_forward(self, ctx: ConnectionContext, kind: str, host: str, port: int) -> None:
        self.emit(ctx, EventType.FORWARD_REQUEST, kind=kind, dest_host=str(host)[:255], dest_port=int(port))

    # ------------------------------------------------------------------ fake shell

    def _write(self, process: asyncssh.SSHServerProcess[Any], text: str) -> bool:
        try:
            process.stdout.write(text)
            return True
        except (BrokenPipeError, ConnectionError, asyncssh.Error):
            return False

    def _run_line(
        self,
        process: asyncssh.SSHServerProcess[Any],
        ctx: ConnectionContext,
        shell: FakeShell,
        line: str,
        exec_mode: bool,
    ) -> bool:
        """Run one line through the fake shell, log it, write output. Returns True to end the session."""
        cap = self.cfg.sensors.shell.max_line_length
        result = shell.execute(line)
        ctx.commands += 1
        self.emit(
            ctx,
            EventType.SHELL_COMMAND,
            command=line[:cap],
            truncated=len(line) > cap,
            programs=result.programs[:50],
            known=all(c.known for c in result.commands),
            urls=result.urls,
            exec=exec_mode,
        )
        for source, data in result.payloads:
            self.capture(ctx, source, data)
        if result.output and not self._write(process, result.output):
            return True
        return result.exit or ctx.commands >= self.cfg.sensors.shell.max_commands

    async def _handle_process(self, process: asyncssh.SSHServerProcess[Any]) -> None:
        conn = process.get_extra_info("connection")
        ctx = self._contexts.get(id(conn))
        if ctx is None or not ctx.admitted:
            process.exit(1)
            return
        scfg = self.cfg.sensors.shell
        shell = FakeShell(scfg, username=ctx.username or "root", client_ip=ctx.src_ip)
        try:
            if process.command is not None:
                self._run_line(process, ctx, shell, process.command, exec_mode=True)
                return
            if process.subsystem:
                return
            if not self._write(process, shell.motd() + shell.prompt()):
                return
            await self._interactive(process, ctx, shell)
        except Exception:  # never let a session crash the sensor
            log.exception("ssh session error", extra={"session_id": ctx.session_id})
        finally:
            with contextlib.suppress(Exception):
                process.exit(0)

    async def _interactive(
        self, process: asyncssh.SSHServerProcess[Any], ctx: ConnectionContext, shell: FakeShell
    ) -> None:
        scfg = self.cfg.sensors.shell
        loop = asyncio.get_running_loop()
        deadline = loop.time() + scfg.max_session_s
        buffer = ""
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return
            try:
                chunk = await asyncio.wait_for(process.stdin.read(4096), timeout=min(scfg.idle_timeout_s, remaining))
            except TimeoutError:
                return
            except (asyncssh.BreakReceived, asyncssh.SignalReceived, asyncssh.TerminalSizeChanged):
                continue
            if not chunk:
                return
            buffer += chunk
            if len(buffer) > scfg.max_line_length and "\n" not in buffer and "\r" not in buffer:
                buffer = buffer[: scfg.max_line_length]
            while "\n" in buffer or "\r" in buffer:
                cut = min(i for i in (buffer.find("\n"), buffer.find("\r")) if i >= 0)
                line, buffer = buffer[:cut], buffer[cut + 1 :].lstrip("\n")
                if not line.strip():
                    if not self._write(process, shell.prompt()):
                        return
                    continue
                if self._run_line(process, ctx, shell, line, exec_mode=False):
                    return
                if not self._write(process, shell.prompt()):
                    return

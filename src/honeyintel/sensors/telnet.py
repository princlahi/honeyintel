"""Low-interaction fake Telnet service (shares the fake shell engine).

Telnet is still the favourite entry point of IoT botnets (Mirai and its many
descendants), whose loaders send recognisable sequences such as ``enable``,
``system``, ``shell``, ``sh`` and ``/bin/busybox <RANDOM>``.
"""

from __future__ import annotations

import asyncio
import contextlib

from honeyintel.config import AppConfig
from honeyintel.logutil import get_logger
from honeyintel.schema import EventType
from honeyintel.sensors.auth import LoginPolicy
from honeyintel.sensors.base import BaseSensor, ConnectionContext
from honeyintel.sensors.eventlog import EventLog
from honeyintel.sensors.fakeshell import FakeShell
from honeyintel.sensors.payloads import PayloadStore

log = get_logger(__name__)

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_ECHO, OPT_SGA = 1, 3
MAX_SUBNEGOTIATION = 1024


class TelnetDecoder:
    """Stateful filter that strips Telnet negotiation (IAC sequences) from a byte stream."""

    def __init__(self) -> None:
        self.state = "data"
        self._sb_len = 0

    def feed(self, data: bytes) -> bytes:
        out = bytearray()
        for b in data:
            if self.state == "data":
                if b == IAC:
                    self.state = "iac"
                else:
                    out.append(b)
            elif self.state == "iac":
                if b == IAC:
                    out.append(IAC)
                    self.state = "data"
                elif b in (WILL, WONT, DO, DONT):
                    self.state = "opt"
                elif b == SB:
                    self.state = "sb"
                    self._sb_len = 0
                else:
                    self.state = "data"
            elif self.state == "opt":
                self.state = "data"
            elif self.state == "sb":
                self._sb_len += 1
                if b == IAC:
                    self.state = "sb_iac"
                elif self._sb_len > MAX_SUBNEGOTIATION:
                    self.state = "data"
            elif self.state == "sb_iac":
                self.state = "data" if b == SE else "sb"
        return bytes(out)


class LineReader:
    """Read CR/LF/CR-NUL terminated lines with caps, timeouts and optional echo."""

    def __init__(self, reader: asyncio.StreamReader, max_line: int, timeout: float) -> None:
        self.reader = reader
        self.decoder = TelnetDecoder()
        self.max_line = max_line
        self.timeout = timeout
        self.buf = b""

    async def readline(self, writer: asyncio.StreamWriter | None = None, echo: bool = True) -> str | None:
        """Return the next line, or ``None`` on EOF/timeout with nothing buffered."""
        while True:
            self.buf = self.buf.lstrip(b"\n\x00")
            positions = [p for p in (self.buf.find(b"\r"), self.buf.find(b"\n")) if p >= 0]
            if positions:
                idx = min(positions)
                line, rest = self.buf[:idx], self.buf[idx + 1 :]
                self.buf = rest
                if echo and writer is not None:
                    writer.write(b"\r\n")
                return line[: self.max_line].decode("utf-8", "replace")
            if len(self.buf) > self.max_line:
                self.buf = self.buf[: self.max_line]
            try:
                data = await asyncio.wait_for(self.reader.read(1024), timeout=self.timeout)
            except TimeoutError:
                return None
            if not data:
                if self.buf.strip():
                    line, self.buf = self.buf, b""
                    return line[: self.max_line].decode("utf-8", "replace")
                return None
            clean = self.decoder.feed(data)
            if echo and writer is not None:
                printable = bytes(b for b in clean if 32 <= b < 127)
                if printable:
                    writer.write(printable)
            self.buf += clean


class TelnetSensor(BaseSensor):
    """Fake Telnet service."""

    name = "telnet"

    def __init__(self, cfg: AppConfig, events: EventLog, payloads: PayloadStore) -> None:
        super().__init__(cfg, events, payloads)
        self.tcfg = cfg.sensors.telnet
        self.policy = LoginPolicy(
            self.tcfg.login_success_rate, self.tcfg.min_failed_before_success, self.tcfg.accepted_credentials
        )
        self._server: asyncio.Server | None = None

    def advertised_port(self) -> int | None:
        return self.tcfg.advertised_port or self.bound_port or self.tcfg.port

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.tcfg.bind, self.tcfg.port, reuse_address=True)
        self.bound_port = self._server.sockets[0].getsockname()[1]
        log.info("telnet sensor listening", extra={"bind": self.tcfg.bind, "port": self.bound_port})

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ctx = self.new_context(writer.get_extra_info("peername"))
        if not self.admit(ctx):
            writer.close()
            return
        reason = "client_closed"
        limit = self.tcfg.login_timeout_s + self.cfg.sensors.shell.max_session_s
        try:
            reason = await asyncio.wait_for(self._session(reader, writer, ctx), timeout=limit)
        except TimeoutError:
            reason = "timeout"
        except ConnectionError:
            reason = "client_closed"
        except Exception:
            reason = "error"
            log.exception("telnet session error", extra={"session_id": ctx.session_id})
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            self.finish(ctx, reason)

    async def _login(self, lines: LineReader, writer: asyncio.StreamWriter, ctx: ConnectionContext) -> bool:
        hostname = self.cfg.sensors.shell.hostname
        for _ in range(self.tcfg.max_auth_attempts):
            writer.write(f"{hostname} login: ".encode())
            await writer.drain()
            user = await lines.readline(writer, echo=True)
            if user is None:
                return False
            writer.write(b"Password: ")
            await writer.drain()
            password = await lines.readline(writer, echo=False)
            if password is None:
                return False
            writer.write(b"\r\n")
            ctx.auth_attempts += 1
            success = self.policy.decide(user, password, ctx.failed_logins, ctx.src_ip)
            self.emit(
                ctx,
                EventType.AUTH_ATTEMPT,
                username=user[:256],
                password=password[:256],
                method="telnet",
                success=success,
            )
            if success:
                ctx.username = user
                ctx.logged_in = True
                return True
            ctx.failed_logins += 1
            writer.write(b"\r\nLogin incorrect\r\n")
        return False

    async def _session(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ctx: ConnectionContext) -> str:
        scfg = self.cfg.sensors.shell
        writer.write(bytes([IAC, WILL, OPT_ECHO, IAC, WILL, OPT_SGA]))
        writer.write(f"{self.tcfg.banner}\r\n\r\n".encode())
        await writer.drain()
        lines = LineReader(reader, scfg.max_line_length, scfg.idle_timeout_s)
        try:
            logged_in = await asyncio.wait_for(self._login(lines, writer, ctx), timeout=self.tcfg.login_timeout_s)
        except TimeoutError:
            return "login_timeout"
        if not logged_in:
            return "auth_failed"
        shell = FakeShell(scfg, username=ctx.username or "root", client_ip=ctx.src_ip)
        writer.write((shell.motd() + shell.prompt()).replace("\n", "\r\n").encode("utf-8", "replace"))
        await writer.drain()
        while ctx.commands < scfg.max_commands:
            line = await lines.readline(writer, echo=True)
            if line is None:
                return "idle_or_eof"
            if not line.strip():
                writer.write(shell.prompt().encode())
                await writer.drain()
                continue
            result = shell.execute(line)
            ctx.commands += 1
            self.emit(
                ctx,
                EventType.SHELL_COMMAND,
                command=line[: scfg.max_line_length],
                truncated=len(line) >= scfg.max_line_length,
                programs=result.programs[:50],
                known=all(c.known for c in result.commands),
                urls=result.urls,
                exec=False,
            )
            for source, data in result.payloads:
                self.capture(ctx, source, data)
            writer.write(
                (result.output + ("" if result.exit else shell.prompt()))
                .replace("\n", "\r\n")
                .encode("utf-8", "replace")
            )
            await writer.drain()
            if result.exit:
                return "logout"
        return "max_commands"

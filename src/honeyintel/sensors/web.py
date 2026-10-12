"""Low-interaction fake HTTP service.

A deliberately small, strictly bounded HTTP/1.x implementation on asyncio
streams (no framework) so that:

* malformed / non-HTTP probes (TLS hellos, SSH banners, garbage) are *logged*
  as ``protocol.error`` instead of being rejected before we see them;
* every read has a size cap (request line + headers, header count, body) and
  a timeout, and the connection is always closed after one response.

Served content: a fake corporate landing/login page and the paths scanners
probe most (``/admin``, ``/wp-login.php``, ``/phpmyadmin``, ``/.env``,
``/.git/config``). The fake ``.env`` / ``.git/config`` embed a per-deployment
*honeytoken* password; if that password is later tried against SSH/Telnet the
engine raises a high-confidence "harvested credential replayed" finding.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import html
import json
import re
import secrets
from dataclasses import dataclass, field
from email.utils import formatdate
from http import HTTPStatus
from urllib.parse import parse_qs, urlsplit

from honeyintel.config import AppConfig
from honeyintel.logutil import get_logger
from honeyintel.schema import EventType
from honeyintel.sensors.base import BaseSensor, ConnectionContext
from honeyintel.sensors.eventlog import EventLog
from honeyintel.sensors.payloads import PayloadStore

log = get_logger(__name__)

METHOD_RE = re.compile(r"^[A-Za-z_-]{1,20}$")
USER_FIELDS = ("username", "user", "login", "log", "email", "uname", "pma_username", "user_login", "userid")
PASS_FIELDS = ("password", "pass", "pwd", "passwd", "pma_password", "user_password", "secret")
MAX_LOGGED_BODY = 16_384
MAX_HEADER_VALUE = 1024


class ProtocolError(Exception):
    """The peer did not speak (bounded) HTTP."""

    def __init__(self, kind: str, status: int, raw: bytes = b"") -> None:
        super().__init__(kind)
        self.kind = kind
        self.status = status
        self.raw = raw


@dataclass
class HTTPRequest:
    """A parsed (size-capped) HTTP request."""

    method: str
    target: str
    path: str
    query: str
    version: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    body_truncated: bool = False


@dataclass
class HTTPResponse:
    """What the router decided to send back."""

    status: int
    body: bytes
    content_type: str = "text/html; charset=UTF-8"
    route: str = "not_found"
    headers: list[tuple[str, str]] = field(default_factory=list)
    honeytoken: str | None = None
    credentials: tuple[str, str, str] | None = None  # (username, password, method)


def load_honeytoken(cfg: AppConfig) -> str:
    """Return the configured honeytoken, or a persistent random one from the state dir."""
    if cfg.sensors.http.honeytoken_password:
        return cfg.sensors.http.honeytoken_password
    path = cfg.resolve(cfg.sensors.state_dir) / "honeytoken.txt"
    try:
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    except OSError:
        pass
    token = f"Pr0d_{secrets.token_urlsafe(9)}!"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(token + "\n", encoding="utf-8")
    except OSError as exc:  # read-only state dir: token still works for this run
        log.warning("could not persist honeytoken", extra={"error": str(exc)})
    return token


# --------------------------------------------------------------------------- parsing


async def read_request(
    reader: asyncio.StreamReader, max_header_bytes: int, max_headers: int, max_body: int
) -> HTTPRequest:
    """Read and parse one request with strict caps.

    Raises:
        ProtocolError: for non-HTTP input, oversized headers or a malformed request.
        asyncio.IncompleteReadError: if the client closed before sending anything.
    """
    first = await reader.read(1)
    for _ in range(4):  # tolerate stray CR/LF before the request line (RFC 9112 2.2)
        if first not in (b"\r", b"\n"):
            break
        first = await reader.read(1)
    if not first:
        raise asyncio.IncompleteReadError(b"", None)
    if first[0] < 0x20:
        # Binary protocol (e.g. a TLS ClientHello starts with 0x16). Such clients send
        # their hello and then wait, so classify on what has arrived instead of
        # waiting for a newline that will never come.
        try:
            more = await asyncio.wait_for(reader.read(511), timeout=0.5)
        except TimeoutError:
            more = b""
        raise ProtocolError(_classify_garbage(first + more), 400, first + more)
    try:
        raw_line = first + await reader.readuntil(b"\n")
    except asyncio.LimitOverrunError as exc:
        raise ProtocolError("request_line_too_long", 414) from exc
    except asyncio.IncompleteReadError as exc:
        partial = first + exc.partial
        raise ProtocolError(_classify_garbage(partial), 400, partial) from exc
    line = raw_line.decode("latin-1").rstrip("\r\n")
    parts = line.split(" ")
    if len(parts) == 3:
        method, target, version = parts
    elif len(parts) == 2:
        (method, target), version = parts, "HTTP/0.9"
    else:
        raise ProtocolError(_classify_garbage(raw_line), 400, raw_line)
    if not METHOD_RE.match(method) or not version.upper().startswith("HTTP/") or not target:
        raise ProtocolError(_classify_garbage(raw_line), 400, raw_line)

    headers: dict[str, str] = {}
    total = len(raw_line)
    count = 0
    while True:
        try:
            hline = await reader.readuntil(b"\n")
        except asyncio.LimitOverrunError as exc:
            raise ProtocolError("header_too_long", 431) from exc
        except asyncio.IncompleteReadError as exc:
            hline = exc.partial
            if not hline:
                break
        total += len(hline)
        if total > max_header_bytes:
            raise ProtocolError("headers_too_large", 431, raw_line)
        text = hline.decode("latin-1").rstrip("\r\n")
        if not text:
            break
        count += 1
        if count > max_headers:
            raise ProtocolError("too_many_headers", 431, raw_line)
        name, sep, value = text.partition(":")
        if not sep:
            continue
        key = name.strip().lower()[:128]
        value = value.strip()[:MAX_HEADER_VALUE]
        headers[key] = f"{headers[key]}, {value}" if key in headers else value

    body, truncated = await _read_body(reader, headers, max_body)
    split = urlsplit(target) if target != "*" else None
    path = (split.path or "/") if split else "*"
    query = split.query if split else ""
    return HTTPRequest(method.upper(), target[:4096], path[:2048], query[:2048], version[:16], headers, body, truncated)


async def _read_body(reader: asyncio.StreamReader, headers: dict[str, str], max_body: int) -> tuple[bytes, bool]:
    if "chunked" in headers.get("transfer-encoding", "").lower():
        chunks: list[bytes] = []
        size_total = 0
        while size_total < max_body:
            size_line = await reader.readuntil(b"\n")
            try:
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
            except ValueError as exc:
                raise ProtocolError("bad_chunk_size", 400) from exc
            if size == 0:
                return b"".join(chunks), False
            take = min(size, max_body - size_total)
            try:
                chunks.append(await reader.readexactly(take))
            except asyncio.IncompleteReadError as exc:
                chunks.append(exc.partial)
                return b"".join(chunks), True
            size_total += take
            if take < size:
                return b"".join(chunks), True
            await reader.readuntil(b"\n")
        return b"".join(chunks), True
    length_header = headers.get("content-length")
    if not length_header:
        return b"", False
    try:
        declared = int(length_header.split(",")[0].strip())
    except ValueError as exc:
        raise ProtocolError("bad_content_length", 400) from exc
    if declared <= 0:
        return b"", False
    take = min(declared, max_body)
    try:
        body = await reader.readexactly(take)
    except asyncio.IncompleteReadError as exc:
        return exc.partial, True
    return body, declared > max_body


def _classify_garbage(raw: bytes) -> str:
    if raw[:1] == b"\x16":
        return "tls_client_hello"
    if raw.startswith(b"SSH-"):
        return "ssh_banner"
    if raw[:1] in (b"\x00", b"\x03", b"\x05"):
        return "binary_protocol"
    return "malformed_request"


def extract_credentials(req: HTTPRequest) -> tuple[str, str] | None:
    """Pull (username, password) out of a form or JSON login body."""
    ctype = req.headers.get("content-type", "").lower()
    text = req.body.decode("utf-8", "replace")
    fields: dict[str, str] = {}
    if "json" in ctype or text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            fields = {str(k).lower(): str(v) for k, v in list(doc.items())[:50] if not isinstance(v, (dict, list))}
    if not fields:
        try:
            parsed = parse_qs(text, keep_blank_values=True, max_num_fields=50)
        except ValueError:
            parsed = {}
        fields = {k.lower(): v[0] for k, v in parsed.items() if v}
    user = next((fields[f] for f in USER_FIELDS if f in fields), None)
    password = next((fields[f] for f in PASS_FIELDS if f in fields), None)
    if user is None and password is None:
        return None
    return (user or "")[:256], (password or "")[:256]


def basic_auth(header: str) -> tuple[str, str] | None:
    """Decode an ``Authorization: Basic`` header."""
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "basic" or not value:
        return None
    try:
        decoded = base64.b64decode(value.strip(), validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return None
    user, _, password = decoded.partition(":")
    return user[:256], password[:256]


# --------------------------------------------------------------------------- content


class SiteContent:
    """Static fake content for the decoy site."""

    def __init__(self, title: str, server_header: str, honeytoken: str) -> None:
        self.title = html.escape(title)
        self.server = server_header
        self.token = honeytoken
        self.app_key = base64.b64encode(hashlib.sha256(honeytoken.encode()).digest()).decode()

    def page(self, heading: str, inner: str) -> bytes:
        return (
            '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f"<title>{heading} | {self.title}</title>"
            "<style>body{font-family:Arial,sans-serif;background:#f3f5f8;margin:0}"
            ".box{max-width:380px;margin:80px auto;background:#fff;padding:32px;border-radius:6px;"
            "box-shadow:0 2px 8px rgba(0,0,0,.1)}input{width:100%;padding:8px;margin:6px 0 14px}"
            "button{background:#1f4e79;color:#fff;border:0;padding:10px 18px}.err{color:#b00020}</style>"
            f'</head><body><div class="box"><h2>{self.title}</h2>{inner}</div></body></html>'
        ).encode()

    def login_form(
        self,
        action: str,
        error: str = "",
        user_field: str = "username",
        pass_field: str = "password",  # noqa: S107 - HTML form field name, not a secret
    ) -> bytes:
        err = f'<p class="err">{html.escape(error)}</p>' if error else ""
        return self.page(
            "Sign in",
            f'{err}<form method="post" action="{action}"><label>Username</label>'
            f'<input name="{user_field}" autocomplete="username"><label>Password</label>'
            f'<input type="password" name="{pass_field}"><button type="submit">Sign in</button></form>',
        )

    def landing(self) -> bytes:
        return self.page(
            "Welcome",
            "<p>Partner portal for carriers and logistics partners.</p>"
            '<p><a href="/login">Sign in to your account</a></p><p><small>&copy; 2026</small></p>',
        )

    def wp_login(self, failed: bool, user: str = "") -> bytes:
        err = (
            f'<div id="login_error"><strong>Error:</strong> The password you entered for the username '
            f"<strong>{html.escape(user)}</strong> is incorrect.</div>"
            if failed
            else ""
        )
        return (
            "<!DOCTYPE html><html><head><title>Log In &lsaquo; Acme Logistics &#8212; WordPress</title>"
            '<meta name="generator" content="WordPress 6.4.3"></head><body class="login">'
            f'<div id="login"><h1><a href="https://wordpress.org/">Powered by WordPress</a></h1>{err}'
            '<form name="loginform" id="loginform" action="/wp-login.php" method="post">'
            '<input type="text" name="log" id="user_login"><input type="password" name="pwd" '
            'id="user_pass"><input type="submit" name="wp-submit" value="Log In"></form></div></body></html>'
        ).encode()

    def phpmyadmin(self, failed: bool) -> bytes:
        err = '<div class="error">mysqli::real_connect(): (HY000/1045): Access denied for user</div>' if failed else ""
        return (
            '<!DOCTYPE HTML><html lang="en" dir="ltr"><head><title>phpMyAdmin</title></head><body>'
            f'<div class="container"><h1>Welcome to <bdo dir="ltr" lang="en">phpMyAdmin</bdo></h1>{err}'
            '<form method="post" action="/phpmyadmin/index.php" name="login_form">'
            '<input type="text" name="pma_username" id="input_username">'
            '<input type="password" name="pma_password" id="input_password">'
            '<input type="submit" value="Go" id="input_go"></form></div></body></html>'
        ).encode()

    def env_file(self) -> bytes:
        return (
            "APP_NAME=PartnerPortal\nAPP_ENV=production\n"
            f"APP_KEY=base64:{self.app_key}\nAPP_DEBUG=false\n"
            "APP_URL=https://portal.acme-logistics.example\n\nLOG_CHANNEL=stack\n\n"
            "DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=portal_prod\n"
            f"DB_USERNAME=portal\nDB_PASSWORD={self.token}\n\n"
            "MAIL_MAILER=smtp\nMAIL_HOST=smtp.acme-logistics.example\nMAIL_PORT=587\n"
            f"MAIL_USERNAME=noreply@acme-logistics.example\nMAIL_PASSWORD={self.token}\n"
        ).encode()

    def git_config(self) -> bytes:
        return (
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
            '\tlogallrefupdates = true\n[remote "origin"]\n'
            f"\turl = https://deploy:{self.token}@git.acme-logistics.example/portal/partner-portal.git\n"
            '\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch "main"]\n\tremote = origin\n'
            "\tmerge = refs/heads/main\n"
        ).encode()

    def not_found(self, path: str) -> bytes:
        return (
            '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>404 Not Found</title>\n'
            "</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n"
            f"<hr>\n<address>{html.escape(self.server)} Server at portal.acme-logistics.example Port 80</address>\n"
            "</body></html>\n"
        ).encode()


def route(req: HTTPRequest, site: SiteContent) -> HTTPResponse:
    """Map a request to a canned response. Pure function (easy to unit test)."""
    path = req.path
    lower = path.lower()
    post = req.method in ("POST", "PUT")

    if req.method == "CONNECT" or req.target.lower().startswith(("http://", "https://")):
        return HTTPResponse(400, site.not_found(path), route="proxy_probe")
    if path in ("/", "/index.html", "/index.php"):
        return HTTPResponse(200, site.landing(), route="landing")
    if lower in ("/login", "/login.php", "/signin", "/user/login", "/account/login"):
        if post:
            creds = extract_credentials(req)
            body = site.login_form("/login", "Invalid username or password.")
            return HTTPResponse(200, body, route="login", credentials=(*creds, "http-form") if creds else None)
        return HTTPResponse(200, site.login_form("/login"), route="login")
    if lower == "/wp-login.php":
        if post:
            creds = extract_credentials(req)
            body = site.wp_login(True, creds[0] if creds else "")
            return HTTPResponse(200, body, route="wp_login", credentials=(*creds, "http-form") if creds else None)
        return HTTPResponse(200, site.wp_login(False), route="wp_login")
    if lower.startswith(("/wp-admin", "/wordpress/wp-admin")):
        return HTTPResponse(
            302, b"", route="wp_admin", headers=[("Location", "/wp-login.php?redirect_to=%2Fwp-admin%2F")]
        )
    if lower.rstrip("/") in ("/phpmyadmin", "/pma", "/phpmyadmin/index.php", "/mysql", "/myadmin"):
        if post:
            creds = extract_credentials(req)
            return HTTPResponse(
                200, site.phpmyadmin(True), route="phpmyadmin", credentials=(*creds, "http-form") if creds else None
            )
        return HTTPResponse(200, site.phpmyadmin(False), route="phpmyadmin")
    if lower.rstrip("/") in ("/admin", "/administrator", "/manager/html", "/admin/login"):
        creds = basic_auth(req.headers.get("authorization", ""))
        return HTTPResponse(
            401,
            site.page("Authorization required", "<p>This server could not verify that you are authorized.</p>"),
            route="admin_basic",
            headers=[("WWW-Authenticate", 'Basic realm="Admin Area"')],
            credentials=(*creds, "http-basic") if creds else None,
        )
    if path == "/.env":
        return HTTPResponse(200, site.env_file(), "text/plain", route="dotenv", honeytoken=site.token)
    if path == "/.git/config":
        return HTTPResponse(200, site.git_config(), "text/plain", route="git_config", honeytoken=site.token)
    if path == "/robots.txt":
        return HTTPResponse(
            200, b"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n", "text/plain", route="robots"
        )
    return HTTPResponse(404, site.not_found(path), route="not_found")


def render(resp: HTTPResponse, server: str, head_only: bool) -> bytes:
    """Serialise a response (always ``Connection: close``)."""
    try:
        reason = HTTPStatus(resp.status).phrase
    except ValueError:  # pragma: no cover
        reason = "Unknown"
    lines = [
        f"HTTP/1.1 {resp.status} {reason}",
        f"Date: {formatdate(usegmt=True)}",
        f"Server: {server}",
        f"Content-Type: {resp.content_type}",
        f"Content-Length: {len(resp.body)}",
        "Connection: close",
        *[f"{k}: {v}" for k, v in resp.headers],
    ]
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
    return head if head_only else head + resp.body


# --------------------------------------------------------------------------- sensor


class HTTPSensor(BaseSensor):
    """Fake HTTP service."""

    name = "http"

    def __init__(self, cfg: AppConfig, events: EventLog, payloads: PayloadStore) -> None:
        super().__init__(cfg, events, payloads)
        self.hcfg = cfg.sensors.http
        self.honeytoken = load_honeytoken(cfg)
        self.site = SiteContent(self.hcfg.site_title, self.hcfg.server_header, self.honeytoken)
        self._server: asyncio.Server | None = None

    def advertised_port(self) -> int | None:
        return self.hcfg.advertised_port or self.bound_port or self.hcfg.port

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle, self.hcfg.bind, self.hcfg.port, limit=self.hcfg.max_header_bytes, reuse_address=True
        )
        self.bound_port = self._server.sockets[0].getsockname()[1]
        log.info("http sensor listening", extra={"bind": self.hcfg.bind, "port": self.bound_port})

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
        reason = "served"
        try:
            await asyncio.wait_for(self._serve(reader, writer, ctx), timeout=self.hcfg.read_timeout_s * 2)
        except TimeoutError:
            reason = "timeout"
        except (ConnectionError, asyncio.IncompleteReadError):
            reason = "client_closed"
        except Exception:
            reason = "error"
            log.exception("http handler error", extra={"session_id": ctx.session_id})
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            self.finish(ctx, reason)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ctx: ConnectionContext) -> None:
        try:
            req = await asyncio.wait_for(
                read_request(reader, self.hcfg.max_header_bytes, self.hcfg.max_headers, self.hcfg.max_body_bytes),
                timeout=self.hcfg.read_timeout_s,
            )
        except ProtocolError as exc:
            self.emit(
                ctx,
                EventType.PROTOCOL_ERROR,
                error=exc.kind,
                preview=exc.raw[:256].decode("latin-1"),
                preview_hex=exc.raw[:64].hex(),
            )
            if exc.kind in (
                "malformed_request",
                "request_line_too_long",
                "header_too_long",
                "headers_too_large",
                "too_many_headers",
                "bad_content_length",
                "bad_chunk_size",
            ):
                writer.write(render(HTTPResponse(exc.status, self.site.not_found("/")), self.hcfg.server_header, False))
                await writer.drain()
            return
        resp = route(req, self.site)
        writer.write(render(resp, self.hcfg.server_header, req.method == "HEAD"))
        await writer.drain()
        self._log_request(ctx, req, resp)

    def _log_request(self, ctx: ConnectionContext, req: HTTPRequest, resp: HTTPResponse) -> None:
        extra = {"honeytoken": resp.honeytoken} if resp.honeytoken else {}
        self.emit(
            ctx,
            EventType.HTTP_REQUEST,
            method=req.method,
            path=req.path,
            query=req.query,
            version=req.version,
            headers=dict(list(req.headers.items())[: self.hcfg.max_headers]),
            user_agent=req.headers.get("user-agent", "")[:512],
            body=req.body[:MAX_LOGGED_BODY].decode("utf-8", "backslashreplace"),
            body_size=len(req.body),
            body_sha256=hashlib.sha256(req.body).hexdigest() if req.body else None,
            body_truncated=req.body_truncated,
            status=resp.status,
            route=resp.route,
            **extra,
        )
        if resp.credentials is not None:
            user, password, method = resp.credentials
            self.emit(ctx, EventType.AUTH_ATTEMPT, username=user, password=password, method=method, success=False)
        elif req.body and len(req.body) >= 16 and req.method in ("POST", "PUT", "PATCH"):
            self.capture(ctx, "http-body", req.body)

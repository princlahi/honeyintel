"""Scripted fake shell - it NEVER executes anything.

Input is parsed with a small quote-aware lexer (``;``, ``&&``, ``||``, ``&``,
pipes, redirections, ``$(...)``, backticks and ``$VAR``) and dispatched to
pure-Python handlers that return canned output and mutate only the per-session
in-memory :class:`~honeyintel.sensors.fakefs.FakeFilesystem`.

Design rules (enforced by ``tests/test_safety.py``):

* no ``subprocess``/``os.system``/``eval``/``exec``/sockets in this module;
* attacker input is never compiled as a regular expression (``grep`` uses
  literal matching) - no ReDoS;
* ``sleep`` returns immediately; recursion (``sh -c``, ``$(...)``, scripts
  piped to ``sh``) is depth-limited; every output is size-capped;
* URLs in ``wget``/``curl``/``tftp``/``ftpget`` commands are *recorded* as
  indicators and a fake file is created - nothing is downloaded.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import posixpath
import random
import re
import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from honeyintel.config import ShellConfig
from honeyintel.sensors.fakefs import FakeFilesystem
from honeyintel.textutil import extract_urls

MAX_DEPTH = 3
MAX_COMMANDS_PER_LINE = 200
MAX_HISTORY = 500
MAX_URLS = 50

ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*)|([?$#0]))")

WRAPPERS = {"sudo", "nohup", "exec", "command", "builtin", "time", "nice", "stdbuf", "setsid", "do", "then"}
SILENT_KEYWORDS = {"for", "while", "until", "if", "fi", "done", "else", "elif", "case", "esac", "{", "}", "function"}
BUSYBOX_APPLETS = {
    "cat",
    "chmod",
    "cp",
    "echo",
    "ls",
    "mkdir",
    "mv",
    "ps",
    "rm",
    "sh",
    "tftp",
    "wget",
    "ftpget",
    "uname",
    "id",
    "whoami",
    "kill",
    "nc",
    "dd",
    "cd",
    "touch",
    "head",
    "tail",
    "grep",
    "wc",
    "hostname",
    "free",
    "df",
    "mount",
    "sleep",
    "base64",
    "md5sum",
    "sha256sum",
    "uptime",
}


@dataclass
class Out:
    """Result of one simple command."""

    stdout: str = ""
    stderr: str = ""
    status: int = 0


@dataclass
class ExecutedCommand:
    """A simple command recognised during parsing."""

    program: str
    argv: list[str]
    known: bool


@dataclass
class ShellResult:
    """What the sensor needs after one line of input."""

    output: str
    exit: bool = False
    commands: list[ExecutedCommand] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    payloads: list[tuple[str, bytes]] = field(default_factory=list)

    @property
    def programs(self) -> list[str]:
        return [c.program for c in self.commands]


@dataclass
class _Run:
    commands: list[ExecutedCommand] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    payloads: list[tuple[str, bytes]] = field(default_factory=list)
    exit: bool = False
    budget: int = MAX_COMMANDS_PER_LINE

    def add_url(self, url: str) -> None:
        url = url.strip().rstrip(".,")
        if url and url not in self.urls and len(self.urls) < MAX_URLS:
            self.urls.append(url[:2000])


@dataclass
class _Redirect:
    fd: str  # "1", "2", "&"
    op: str  # ">", ">>", "<", ">&"
    target: str


def _to_bytes(text: str) -> bytes:
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return text.encode("utf-8", errors="replace")


# --------------------------------------------------------------------------- lexing


def split_commands(text: str) -> list[tuple[str, list[str]]]:
    """Split a line into ``(connector, [pipeline stages])`` respecting quotes.

    ``connector`` is the operator that precedes the command: ``;`` (always run),
    ``&&`` (run if previous succeeded) or ``||`` (run if previous failed).
    """
    result: list[tuple[str, list[str]]] = []
    stages: list[str] = []
    buf: list[str] = []
    connector = ";"
    sq = dq = bt = False
    depth = 0
    i, n = 0, len(text)

    def end_stage() -> None:
        stages.append("".join(buf))
        buf.clear()

    def end_command(next_connector: str) -> None:
        nonlocal connector, stages
        end_stage()
        if any(s.strip() for s in stages):
            result.append((connector, list(stages)))
        stages = []
        connector = next_connector

    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if sq:
            buf.append(c)
            if c == "'":
                sq = False
            i += 1
            continue
        if c == "\\" and nxt:
            buf.append(c + nxt)
            i += 2
            continue
        if c == "'" and not dq and not bt:
            sq = True
        elif c == '"' and not bt:
            dq = not dq
        elif c == "`" and not dq:
            bt = not bt
        elif c == "$" and nxt == "(":
            depth += 1
            buf.append("$(")
            i += 2
            continue
        elif c == ")" and depth > 0:
            depth -= 1
        elif not dq and not bt and depth == 0:
            if c in ";\n":
                end_command(";")
                i += 1
                continue
            if c == "&" and nxt == "&":
                end_command("&&")
                i += 2
                continue
            if c == "|" and nxt == "|":
                end_command("||")
                i += 2
                continue
            if c == "|":
                end_stage()
                i += 1
                continue
            if c == "&" and (nxt == ">" or (buf and buf[-1].endswith(">"))):
                buf.append(c)
                i += 1
                continue
            if c == "&":
                end_command(";")
                i += 1
                continue
        buf.append(c)
        i += 1
    end_command(";")
    return result


def extract_redirects(text: str) -> tuple[str, list[_Redirect]]:
    """Remove redirections (``>f``, ``2>/dev/null``, ``2>&1``, ``<f``) from a stage."""
    out: list[str] = []
    redirects: list[_Redirect] = []
    sq = dq = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if sq:
            out.append(c)
            sq = c != "'"
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(text[i : i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = True
            out.append(c)
            i += 1
            continue
        if c == '"':
            dq = not dq
            out.append(c)
            i += 1
            continue
        if not dq and c in "<>":
            fd = "1" if c == ">" else "0"
            # fd prefix: digit or '&' that starts a word, e.g. "2>" or "&>"
            if out and out[-1] in ("1", "2", "&") and (len(out) == 1 or out[-2] in " \t"):
                fd = out.pop()
            op = c
            i += 1
            if c == ">" and i < n and text[i] == ">":
                op = ">>"
                i += 1
            elif c == ">" and i < n and text[i] == "&":
                op = ">&"
                i += 1
            while i < n and text[i] in " \t":
                i += 1
            start = i
            tq: str | None = None
            while i < n and (tq or text[i] not in " \t<>"):
                if tq and text[i] == tq:
                    tq = None
                elif not tq and text[i] in "'\"":
                    tq = text[i]
                i += 1
            target = text[start:i].strip("'\"")
            redirects.append(_Redirect(fd, op, target))
            out.append(" ")
            continue
        out.append(c)
        i += 1
    return "".join(out), redirects


def tokenize(text: str) -> list[str]:
    """Split a command into words (POSIX rules, tolerant of unbalanced quotes)."""
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


# --------------------------------------------------------------------------- shell


class FakeShell:
    """A per-session fake shell."""

    def __init__(
        self,
        cfg: ShellConfig,
        username: str = "root",
        client_ip: str | None = None,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.cfg = cfg
        self.username = username or "root"
        self.client_ip = client_ip or "10.10.0.2"
        self.rng = rng or random.Random()
        self.clock = clock
        self.fs = FakeFilesystem(cfg, self.username, client_ip, cfg.max_fs_bytes)
        self.home = self.fs.home
        self.cwd = self.home
        self.history: list[str] = []
        self.crontab: str | None = None
        self.last_status = 0
        self.env: dict[str, str] = {
            "HOME": self.home,
            "USER": self.username,
            "LOGNAME": self.username,
            "SHELL": "/bin/bash",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "PWD": self.cwd,
            "HOSTNAME": cfg.hostname,
            "LANG": "C.UTF-8",
            "TERM": "xterm-256color",
        }
        self._handlers: dict[str, Callable[[list[str], str, _Run, int], Out]] = {
            "uname": self._uname,
            "whoami": self._whoami,
            "id": self._id,
            "pwd": self._pwd,
            "cd": self._cd,
            "ls": self._ls,
            "dir": self._ls,
            "cat": self._cat,
            "echo": self._echo,
            "printf": self._printf,
            "hostname": self._hostname,
            "uptime": self._uptime,
            "w": self._w,
            "who": self._who,
            "users": self._users,
            "last": self._last,
            "ps": self._ps,
            "top": self._top,
            "free": self._free,
            "df": self._df,
            "nproc": self._nproc,
            "lscpu": self._lscpu,
            "ifconfig": self._ifconfig,
            "ip": self._ip,
            "netstat": self._netstat,
            "ss": self._netstat,
            "env": self._env,
            "printenv": self._env,
            "export": self._export,
            "unset": self._unset,
            "history": self._history,
            "which": self._which,
            "type": self._type,
            "wget": self._wget,
            "curl": self._curl,
            "tftp": self._tftp,
            "ftpget": self._ftpget,
            "chmod": self._chmod,
            "chown": self._noop,
            "chgrp": self._noop,
            "chattr": self._noop,
            "lsattr": self._lsattr,
            "rm": self._rm,
            "rmdir": self._rmdir,
            "mkdir": self._mkdir,
            "touch": self._touch,
            "cp": self._cp,
            "mv": self._mv,
            "ln": self._noop,
            "crontab": self._crontab,
            "passwd": self._passwd,
            "chpasswd": self._noop,
            "useradd": self._noop,
            "adduser": self._noop,
            "usermod": self._noop,
            "userdel": self._noop,
            "systemctl": self._systemctl,
            "service": self._noop,
            "kill": self._noop,
            "pkill": self._noop,
            "killall": self._noop,
            "sleep": self._noop,
            "true": self._noop,
            "false": self._false,
            "test": self._noop,
            "[": self._noop,
            ":": self._noop,
            "exit": self._exit,
            "logout": self._exit,
            "quit": self._exit,
            "clear": self._clear,
            "grep": self._grep,
            "egrep": self._grep,
            "wc": self._wc,
            "head": self._head,
            "tail": self._tail,
            "sort": self._sort,
            "uniq": self._uniq,
            "cut": self._cut,
            "awk": self._awk,
            "sed": self._passthrough,
            "tr": self._passthrough,
            "xargs": self._noop,
            "tee": self._tee,
            "base64": self._base64,
            "md5sum": self._hashsum,
            "sha256sum": self._hashsum,
            "sha1sum": self._hashsum,
            "date": self._date,
            "sh": self._sh,
            "bash": self._sh,
            "ash": self._sh,
            "dash": self._sh,
            "source": self._source,
            ".": self._source,
            "busybox": self._busybox,
            "enable": self._noop,
            "system": self._noop,
            "shell": self._noop,
            "linuxshell": self._noop,
            "python3": self._interpreter,
            "perl": self._interpreter,
            "php": self._not_found,
            "python": self._not_found,
            "ruby": self._not_found,
            "node": self._not_found,
            "nvidia-smi": self._not_found,
            "docker": self._not_found,
            "screen": self._not_found,
            "tmux": self._not_found,
            "yum": self._not_found,
            "dnf": self._not_found,
            "apk": self._not_found,
            "pip": self._not_found,
            "nmap": self._not_found,
            "masscan": self._not_found,
            "zmap": self._not_found,
            "apt": self._apt,
            "apt-get": self._apt,
            "dpkg": self._noop,
            "iptables": self._noop,
            "ufw": self._ufw,
            "setenforce": self._noop,
            "nc": self._outbound,
            "ncat": self._outbound,
            "netcat": self._outbound,
            "ssh": self._outbound,
            "scp": self._outbound,
            "telnet": self._outbound,
            "ping": self._outbound,
            "socat": self._outbound,
            "ftp": self._outbound,
            "tar": self._archive,
            "unzip": self._archive,
            "gzip": self._archive,
            "gunzip": self._archive,
            "bzip2": self._archive,
            "xz": self._archive,
            "mount": self._mount,
            "dmesg": self._dmesg,
            "lspci": self._lspci,
            "dmidecode": self._dmidecode,
            "lsb_release": self._lsb_release,
            "hostnamectl": self._hostnamectl,
            "getconf": self._getconf,
            "arch": self._arch,
            "locale": self._locale,
            "su": self._noop,
            "alias": self._noop,
            "unalias": self._noop,
            "set": self._noop,
            "ulimit": self._ulimit,
            "umask": self._umask,
            "dd": self._dd,
            "ssh-keygen": self._ssh_keygen,
            "openssl": self._noop,
            "find": self._find,
            "du": self._du,
            "file": self._file,
            "stat": self._stat,
            "vi": self._noop,
            "vim": self._noop,
            "nano": self._noop,
            "pgrep": self._false,
            "lsof": self._noop,
            "rsync": self._outbound,
            "fuser": self._noop,
            "sync": self._noop,
        }

    # ------------------------------------------------------------------ public

    def motd(self) -> str:
        """Login banner (Ubuntu-style MOTD)."""
        now = datetime.fromtimestamp(self.clock(), UTC)
        return (
            f"Welcome to {self.cfg.os_pretty_name} (GNU/Linux {self.cfg.kernel} {self.cfg.arch})\n\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/pro\n\n"
            f"  System information as of {now:%a %b %d %H:%M:%S UTC %Y}\n\n"
            "  System load:  0.08               Processes:             112\n"
            "  Usage of /:   23.4% of 38.58GB   Users logged in:       0\n"
            "  Memory usage: 21%                IPv4 address for eth0: 10.10.0.5\n"
            "  Swap usage:   0%\n\n"
            f"Last login: {now:%a %b %d} 22:41:17 {now:%Y} from 10.10.0.2\n"
        )

    def prompt(self) -> str:
        """Bash-style prompt for the current user and directory."""
        cwd = self.cwd
        if cwd == self.home:
            cwd = "~"
        elif cwd.startswith(self.home + "/"):
            cwd = "~" + cwd[len(self.home) :]
        sigil = "#" if self.username == "root" else "$"
        return f"{self.username}@{self.cfg.hostname}:{cwd}{sigil} "

    def execute(self, line: str) -> ShellResult:
        """Interpret one line of attacker input and return scripted output."""
        text = line[: self.cfg.max_line_length].replace("\r", "").replace("\x00", "")
        if not text.strip():
            return ShellResult("")
        if len(self.history) < MAX_HISTORY:
            self.history.append(text)
        run = _Run()
        for url in extract_urls(text):
            run.add_url(url)
        output = self._run_script(text, run, depth=0, stdin="")
        output = output[: self.cfg.max_output_bytes]
        return ShellResult(output, run.exit, run.commands, run.urls, run.payloads)

    # ------------------------------------------------------------------ interpreter

    def _run_script(self, text: str, run: _Run, depth: int, stdin: str) -> str:
        output: list[str] = []
        for connector, stages in split_commands(text):
            if run.exit or run.budget <= 0:
                break
            if connector == "&&" and self.last_status != 0:
                continue
            if connector == "||" and self.last_status == 0:
                continue
            output.append(self._run_pipeline(stages, run, depth, stdin))
        return "".join(output)

    def _run_pipeline(self, stages: list[str], run: _Run, depth: int, stdin: str) -> str:
        data = stdin
        terminal: list[str] = []
        status = 0
        for index, stage in enumerate(stages):
            if run.budget <= 0:
                break
            run.budget -= 1
            res = self._run_stage(stage, data, run, depth)
            terminal.append(res.stderr)
            status = res.status
            if index == len(stages) - 1:
                terminal.append(res.stdout)
            data = res.stdout
        self.last_status = status
        return "".join(terminal)

    def _run_stage(self, stage: str, stdin: str, run: _Run, depth: int) -> Out:
        clean, redirects = extract_redirects(stage)
        expanded = self._expand(clean, run, depth)
        argv = tokenize(expanded)
        for r in redirects:
            if r.op == "<" and r.target:
                content = self.fs.read(self.fs.resolve(self.cwd, r.target))
                if content is None:
                    return Out(stderr=f"-bash: {r.target}: No such file or directory\n", status=1)
                stdin = content
        res = self._run_simple(argv, stdin, run, depth)
        for r in redirects:
            if r.op in (">", ">>") and r.target:
                if r.fd in ("1", "&"):
                    err = self._redirect_write(r.target, res.stdout, r.op == ">>", run)
                    res.stdout = ""
                    if err:
                        res.stderr += f"-bash: {err}\n"
                        res.status = 1
                if r.fd in ("2", "&"):
                    if r.target not in ("/dev/null",):
                        self._redirect_write(r.target, res.stderr, r.op == ">>", run)
                    res.stderr = ""
            elif r.op == ">&" and r.fd == "2" and r.target == "1":
                res.stdout += res.stderr
                res.stderr = ""
        return res

    def _redirect_write(self, target: str, data: str, append: bool, run: _Run) -> str | None:
        if target in ("/dev/null", "/dev/zero"):
            return None
        path = self.fs.resolve(self.cwd, target)
        err = self.fs.write(path, data, append=append)
        if err is None and len(data) >= 16:
            run.payloads.append(("shell-redirect", _to_bytes(data)))
        return err

    def _expand(self, text: str, run: _Run, depth: int) -> str:
        """Expand ``$(...)``, backticks and ``$VAR`` outside single quotes (fake output only)."""
        out: list[str] = []
        sq = dq = False
        i, n = 0, len(text)
        while i < n:
            c = text[i]
            if sq:
                out.append(c)
                sq = c != "'"
                i += 1
                continue
            if c == "\\" and i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
                continue
            if c == "'" and not dq:
                sq = True
                out.append(c)
                i += 1
                continue
            if c == '"':
                dq = not dq
                out.append(c)
                i += 1
                continue
            if c == "$" and text.startswith("$(", i):
                j, level = i + 2, 1
                while j < n and level:
                    level += {"(": 1, ")": -1}.get(text[j], 0)
                    j += 1
                inner = text[i + 2 : j - 1] if level == 0 else text[i + 2 :]
                out.append(self._substitute(inner, run, depth, dq))
                i = j
                continue
            if c == "`":
                j = text.find("`", i + 1)
                j = n if j == -1 else j
                out.append(self._substitute(text[i + 1 : j], run, depth, dq))
                i = j + 1
                continue
            if c == "$":
                m = VAR_RE.match(text, i)
                if m:
                    name = m.group(1) or m.group(2) or m.group(3)
                    value = {"?": str(self.last_status), "$": "2312", "#": "0", "0": "-bash"}.get(
                        name, self.env.get(name, "")
                    )
                    out.append(self._quote_inserted(value, dq))
                    i = m.end()
                    continue
            out.append(c)
            i += 1
        return "".join(out)

    def _substitute(self, inner: str, run: _Run, depth: int, in_dq: bool) -> str:
        if depth >= MAX_DEPTH:
            return ""
        saved = self.last_status
        result = self._run_script(inner, run, depth + 1, "").rstrip("\n")
        self.last_status = saved
        return self._quote_inserted(result, in_dq)

    @staticmethod
    def _quote_inserted(value: str, in_dq: bool) -> str:
        specials = '\\"' if in_dq else "\\\"'"
        return "".join("\\" + ch if ch in specials else ch for ch in value)

    def _run_simple(self, argv: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if not argv:
            return Out()
        assignments: dict[str, str] = {}
        while argv and ASSIGN_RE.match(argv[0]):
            key, _, value = argv[0].partition("=")
            assignments[key] = value
            argv = argv[1:]
        if not argv:
            self.env.update(assignments)
            return Out()
        while argv and argv[0] in WRAPPERS:
            run.commands.append(ExecutedCommand(argv[0], argv[:1], True))
            argv = argv[1:]
            while argv and argv[0].startswith("-"):
                argv = argv[1:]
        if argv and argv[0] == "timeout" and len(argv) > 2:
            argv = argv[2:]
        if not argv:
            return Out()
        if argv[0] in SILENT_KEYWORDS:
            run.commands.append(ExecutedCommand(argv[0], argv, True))
            return Out()
        prog = argv[0]
        name = posixpath.basename(prog) or prog
        handler = self._handlers.get(name)
        if "/" in prog and (handler is None or prog.startswith((".", "/tmp", "/var/tmp", "/dev/shm"))):
            return self._run_path(prog, argv, run, depth)
        run.commands.append(ExecutedCommand(name, argv[:64], handler is not None))
        if handler is None:
            return Out(stderr=f"-bash: {name}: command not found\n", status=127)
        return handler(argv[1:], stdin, run, depth)

    def _run_path(self, prog: str, argv: list[str], run: _Run, depth: int) -> Out:
        path = self.fs.resolve(self.cwd, prog)
        run.commands.append(ExecutedCommand(prog, argv[:64], False))
        if self.fs.is_dir(path):
            return Out(stderr=f"-bash: {prog}: Is a directory\n", status=126)
        content = self.fs.read(path)
        if content is None:
            return Out(stderr=f"-bash: {prog}: No such file or directory\n", status=127)
        if content.startswith("#!") and depth < MAX_DEPTH and not self.fs.files[path].downloaded:
            return Out(self._run_script(content, run, depth + 1, ""))
        return Out()

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _flags(args: list[str]) -> tuple[set[str], list[str]]:
        flags: set[str] = set()
        rest: list[str] = []
        for a in args:
            if a.startswith("--") and len(a) > 2:
                flags.add(a)
            elif a.startswith("-") and len(a) > 1:
                flags.update(a[1:])
            else:
                rest.append(a)
        return flags, rest

    def _path(self, p: str) -> str:
        return self.fs.resolve(self.cwd, p)

    def _now(self) -> datetime:
        return datetime.fromtimestamp(self.clock(), UTC)

    def _not_found(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        name = run.commands[-1].program if run.commands else "command"
        return Out(stderr=f"-bash: {name}: command not found\n", status=127)

    def _noop(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out()

    def _false(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(status=1)

    def _passthrough(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(stdout=stdin)

    def _exit(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        run.exit = True
        return Out(stdout="logout\n")

    def _clear(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(stdout="\x1b[H\x1b[2J")

    # ------------------------------------------------------------------ identity / system info

    def _uname(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        flags, _ = self._flags(args)
        c = self.cfg
        version = "#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024"
        if "a" in flags or "--all" in flags:
            return Out(f"Linux {c.hostname} {c.kernel} {version} {c.arch} {c.arch} {c.arch} GNU/Linux\n")
        parts = {
            "s": "Linux",
            "n": c.hostname,
            "r": c.kernel,
            "v": version,
            "m": c.arch,
            "p": c.arch,
            "i": c.arch,
            "o": "GNU/Linux",
        }
        selected = [parts[f] for f in "snrvmpio" if f in flags] or ["Linux"]
        return Out(" ".join(selected) + "\n")

    def _whoami(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(f"{self.username}\n")

    def _id(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if self.username == "root":
            return Out("uid=0(root) gid=0(root) groups=0(root)\n")
        u = self.username
        return Out(f"uid=1000({u}) gid=1000({u}) groups=1000({u}),4(adm),27(sudo)\n")

    def _pwd(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(self.cwd + "\n")

    def _hostname(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if "-I" in args or "-i" in args:
            return Out("10.10.0.5 \n")
        return Out(self.cfg.hostname + "\n")

    def _uptime_line(self) -> str:
        return f" {self._now():%H:%M:%S} up 41 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\n"

    def _uptime(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if "-p" in args:
            return Out("up 5 weeks, 6 days, 3 hours, 12 minutes\n")
        return Out(self._uptime_line())

    def _w(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            self._uptime_line()
            + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
            + f"{self.username:<8} pts/0    {self.client_ip:<16} {self._now():%H:%M}    0.00s  0.02s  0.00s w\n"
        )

    def _who(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(f"{self.username}     pts/0        {self._now():%Y-%m-%d %H:%M} ({self.client_ip})\n")

    def _users(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(f"{self.username}\n")

    def _last(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            f"{self.username}     pts/0        {self.client_ip:<16} {self._now():%a %b %d %H:%M}   still logged in\n"
            "ubuntu   pts/0        10.10.0.2        Sun Oct 11 22:41 - 23:02  (00:21)\n\n"
            "wtmp begins Tue Sep  1 08:12:44 2026\n"
        )

    def _ps(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        rows = [
            ("root", 1, "0.0", "0.2", "/sbin/init"),
            ("root", 412, "0.0", "0.4", "/lib/systemd/systemd-journald"),
            ("root", 655, "0.0", "0.1", "/usr/sbin/cron -f"),
            ("root", 701, "0.0", "0.2", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
            ("mysql", 822, "0.3", "9.8", "/usr/sbin/mysqld"),
            ("root", 905, "0.0", "0.7", "/usr/sbin/apache2 -k start"),
            ("www-data", 911, "0.0", "0.3", "/usr/sbin/apache2 -k start"),
            (self.username, 2311, "0.0", "0.1", "-bash"),
            (self.username, 2398, "0.0", "0.0", "ps " + " ".join(args)),
        ]
        if any("e" in a or "a" in a or "x" in a for a in args):
            lines = ["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"]
            lines += [
                f"{u:<10} {pid:>5} {cpu:>4} {mem:>4} 168904 11980 ?        Ss   Sep01   0:12 {cmd}"
                for u, pid, cpu, mem, cmd in rows
            ]
            return Out("\n".join(lines) + "\n")
        return Out("    PID TTY          TIME CMD\n   2311 pts/0    00:00:00 bash\n   2398 pts/0    00:00:00 ps\n")

    def _top(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            f"top - {self._now():%H:%M:%S} up 41 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\n"
            "Tasks: 112 total,   1 running, 111 sleeping,   0 stopped,   0 zombie\n"
            "%Cpu(s):  0.7 us,  0.3 sy,  0.0 ni, 98.9 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n"
            f"MiB Mem :   {self.cfg.mem_total_kb / 1024:.1f} total,   1664.2 free,    793.3 used,   1478.5 buff/cache\n"
            "MiB Swap:      0.0 total,      0.0 free,      0.0 used.   2875.6 avail Mem\n\n"
            "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
            "    822 mysql     20   0 1798312 396112  35512 S   0.3   9.8  89:12.41 mysqld\n"
            "      1 root      20   0  168904  11980   8452 S   0.0   0.3   0:12.33 systemd\n"
        )

    def _free(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        total = self.cfg.mem_total_kb
        used, free_, shared, cache = int(total * 0.2), int(total * 0.42), 1340, int(total * 0.37)
        avail = int(total * 0.73)
        if "-h" in args or "--human" in args:

            def h(kb: int) -> str:
                return f"{kb / 1048576:.1f}Gi" if kb >= 1048576 else f"{kb / 1024:.0f}Mi"

            vals = [h(total), h(used), h(free_), h(shared), h(cache), h(avail)]
        else:
            div = 1024 if "-m" in args else (1048576 if "-g" in args else 1)
            vals = [str(v // div) for v in (total, used, free_, shared, cache, avail)]
        return Out(
            "               total        used        free      shared  buff/cache   available\n"
            f"Mem:    {vals[0]:>12}{vals[1]:>12}{vals[2]:>12}{vals[3]:>12}{vals[4]:>12}{vals[5]:>12}\n"
            f"Swap:   {'0':>12}{'0':>12}{'0':>12}\n"
        )

    def _df(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if any("h" in a for a in args if a.startswith("-")):
            return Out(
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/root        39G  9.1G   30G  24% /\n"
                "tmpfs           1.9G     0  1.9G   0% /dev/shm\n"
                "tmpfs           394M  1.1M  393M   1% /run\n"
                "/dev/sda15      105M  6.1M   99M   6% /boot/efi\n"
            )
        return Out(
            "Filesystem     1K-blocks    Used Available Use% Mounted on\n"
            "/dev/root       40453612 9493124  30943704  24% /\n"
            "tmpfs            2015232       0   2015232   0% /dev/shm\n"
        )

    def _nproc(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(f"{self.cfg.cpu_count}\n")

    def _lscpu(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        c = self.cfg
        return Out(
            f"Architecture:            {c.arch}\n  CPU op-mode(s):        32-bit, 64-bit\n"
            "  Address sizes:         46 bits physical, 48 bits virtual\n  Byte Order:            Little Endian\n"
            f"CPU(s):                  {c.cpu_count}\n  On-line CPU(s) list:   0-{max(0, c.cpu_count - 1)}\n"
            f"Vendor ID:               GenuineIntel\n  Model name:            {c.cpu_model}\n"
            "    CPU family:          6\n    Model:               79\n    Thread(s) per core:  1\n"
            f"    Core(s) per socket:  {c.cpu_count}\n    Socket(s):           1\n"
            "Virtualization features:\n  Hypervisor vendor:     KVM\n  Virtualization type:   full\n"
        )

    def _ifconfig(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            "        inet 10.10.0.5  netmask 255.255.255.0  broadcast 10.10.0.255\n"
            "        inet6 fe80::5054:ff:fe12:3456  prefixlen 64  scopeid 0x20<link>\n"
            "        ether 52:54:00:12:34:56  txqueuelen 1000  (Ethernet)\n"
            "        RX packets 18922412  bytes 3412093351 (3.4 GB)\n"
            "        TX packets 15011923  bytes 2981127732 (2.9 GB)\n\n"
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            "        inet 127.0.0.1  netmask 255.0.0.0\n"
        )

    def _ip(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        sub = args[0] if args else ""
        if sub.startswith("r"):
            return Out(
                "default via 10.10.0.1 dev eth0 proto dhcp src 10.10.0.5 metric 100\n"
                "10.10.0.0/24 dev eth0 proto kernel scope link src 10.10.0.5 metric 100\n"
            )
        if sub.startswith("a") or sub == "-4" or sub.startswith("-br"):
            return Out(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
                "    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff\n"
                "    inet 10.10.0.5/24 metric 100 brd 10.10.0.255 scope global dynamic eth0\n"
            )
        return Out(stderr="Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n", status=255)

    def _netstat(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            "Active Internet connections (servers and established)\n"
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
            "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
            "tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN\n"
            f"tcp        0     36 10.10.0.5:22            {self.client_ip}:51234      ESTABLISHED\n"
            "tcp6       0      0 :::80                   :::*                    LISTEN\n"
        )

    def _env(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if args and not args[0].startswith("-") and "=" not in args[0]:
            return Out(self.env.get(args[0], "") + "\n" if args[0] in self.env else "", status=0)
        return Out("".join(f"{k}={v}\n" for k, v in self.env.items()))

    def _export(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        for a in args:
            if "=" in a:
                key, _, value = a.partition("=")
                self.env[key] = value
        return Out()

    def _unset(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        for a in args:
            self.env.pop(a, None)
        return Out()

    def _history(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if "-c" in args:
            self.history.clear()
            return Out()
        return Out("".join(f"{i + 1:>5}  {h}\n" for i, h in enumerate(self.history[-100:])))

    def _which(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        found = []
        for a in args:
            if a.startswith("-"):
                continue
            path = f"/usr/bin/{a}"
            if path in self.fs.files or f"/bin/{a}" in self.fs.files:
                found.append(path if path in self.fs.files else f"/bin/{a}")
        return Out("".join(f + "\n" for f in found), status=0 if found else 1)

    def _type(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        out, err = [], []
        for a in args:
            if a in self._handlers and a in {"cd", "echo", "export", "history", "pwd", "type"}:
                out.append(f"{a} is a shell builtin\n")
            elif f"/usr/bin/{a}" in self.fs.files or f"/bin/{a}" in self.fs.files:
                out.append(f"{a} is /usr/bin/{a}\n")
            else:
                err.append(f"-bash: type: {a}: not found\n")
        return Out("".join(out), "".join(err), 1 if err else 0)

    def _date(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if any(a.startswith("+%s") for a in args):
            return Out(f"{int(self.clock())}\n")
        return Out(f"{self._now():%a %b %d %H:%M:%S UTC %Y}\n")

    def _mount(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(self.fs.read("/proc/mounts") or "")

    def _dmesg(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(stderr="dmesg: read kernel buffer failed: Operation not permitted\n", status=1)

    def _lspci(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            "00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n"
            "00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]\n"
            "00:02.0 VGA compatible controller: Cirrus Logic GD 5446\n"
            "00:03.0 Ethernet controller: Red Hat, Inc. Virtio network device\n"
        )

    def _dmidecode(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            "# dmidecode 3.3\nGetting SMBIOS data from sysfs.\n\nHandle 0x0100, DMI type 1, 27 bytes\n"
            "System Information\n\tManufacturer: QEMU\n\tProduct Name: Standard PC (i440FX + PIIX, 1996)\n"
            "\tVersion: pc-i440fx-6.2\n"
        )

    def _lsb_release(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            "No LSB modules are available.\nDistributor ID:\tUbuntu\n"
            f"Description:\t{self.cfg.os_pretty_name}\nRelease:\t22.04\nCodename:\tjammy\n"
        )

    def _hostnamectl(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        c = self.cfg
        return Out(
            f" Static hostname: {c.hostname}\n       Icon name: computer-vm\n         Chassis: vm\n"
            "  Virtualization: kvm\n"
            f"Operating System: {c.os_pretty_name}\n          Kernel: Linux {c.kernel}\n"
            f"    Architecture: {'x86-64' if c.arch == 'x86_64' else c.arch}\n"
        )

    def _getconf(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if args and args[0] == "LONG_BIT":
            return Out("64\n")
        if args and args[0] in ("_NPROCESSORS_ONLN", "_NPROCESSORS_CONF"):
            return Out(f"{self.cfg.cpu_count}\n")
        return Out(stderr="Usage: getconf [-v specification] variable_name [pathname]\n", status=1)

    def _arch(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(self.cfg.arch + "\n")

    def _locale(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out('LANG=C.UTF-8\nLANGUAGE=\nLC_CTYPE="C.UTF-8"\nLC_ALL=\n')

    def _ulimit(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out("unlimited\n" if not args or args == ["-f"] else "")

    def _umask(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out("0022\n" if not args else "")

    def _ssh_keygen(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            "Generating public/private rsa key pair.\n"
            f"Your identification has been saved in {self.home}/.ssh/id_rsa\n"
            f"Your public key has been saved in {self.home}/.ssh/id_rsa.pub\n"
        )

    # ------------------------------------------------------------------ files

    def _cd(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        target = args[0] if args else self.home
        if target == "-":
            target = self.env.get("OLDPWD", self.cwd)
        path = self._path(target)
        if not self.fs.is_dir(path):
            reason = "Not a directory" if self.fs.is_file(path) else "No such file or directory"
            return Out(stderr=f"-bash: cd: {target}: {reason}\n", status=1)
        self.env["OLDPWD"] = self.cwd
        self.cwd = path
        self.env["PWD"] = path
        return Out()

    def _long_entry(self, path: str, name: str) -> str:
        if self.fs.is_dir(path):
            return f"drwxr-xr-x  2 root root    4096 Apr 15  2024 {name}"
        node = self.fs.files[path]
        size = len(node.content) if not node.downloaded else max(len(node.content), 1)
        return f"{node.mode}  1 {node.owner} {node.owner} {size:>7} {node.date} {name}"

    def _ls(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        flags, paths = self._flags(args)
        show_all = "a" in flags or "A" in flags or "--all" in flags
        long_fmt = "l" in flags
        out: list[str] = []
        err: list[str] = []
        targets = paths or ["."]
        for t in targets:
            path = self._path(t)
            if self.fs.is_file(path):
                out.append(self._long_entry(path, t) if long_fmt else t)
                continue
            if not self.fs.is_dir(path):
                err.append(f"ls: cannot access '{t}': No such file or directory\n")
                continue
            names = self.fs.listdir(path)
            if not show_all:
                names = [n for n in names if not n.startswith(".")]
            if len(targets) > 1:
                out.append(f"{t}:")
            if long_fmt:
                out.append(f"total {4 * (len(names) + 2)}")
                if show_all and "A" not in flags:
                    out.append("drwx------  5 root root    4096 Oct 12 10:14 .")
                    out.append("drwxr-xr-x 19 root root    4096 Sep  1 08:12 ..")
                out.extend(self._long_entry(posixpath.join(path, n), n) for n in names)
            else:
                if show_all and "A" not in flags:
                    names = [".", "..", *names]
                out.append("  ".join(names) if names else "")
        text = "\n".join(line for line in out if line is not None)
        return Out(text + "\n" if text else "", "".join(err), 2 if err else 0)

    def _cat(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        files = [a for a in args if not a.startswith("-") or a == "-"]
        if not files:
            return Out(stdin)
        out, err = [], []
        for f in files:
            if f == "-":
                out.append(stdin)
                continue
            path = self._path(f)
            if self.fs.is_dir(path):
                err.append(f"cat: {f}: Is a directory\n")
                continue
            content = self.fs.read(path)
            if content is None:
                err.append(f"cat: {f}: No such file or directory\n")
            else:
                out.append(content)
        return Out("".join(out), "".join(err), 1 if err else 0)

    @staticmethod
    def _unescape(text: str) -> str:
        """Interpret ``echo -e`` / ``printf`` escapes (``\\xHH``, ``\\0NNN``, ``\\n``...)."""
        simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "e": "\x1b", "0": "\0"}
        out: list[str] = []
        i, n = 0, len(text)
        while i < n:
            c = text[i]
            if c == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt == "x":
                    m = re.match(r"[0-9a-fA-F]{1,2}", text[i + 2 : i + 4])
                    if m:
                        out.append(chr(int(m.group(0), 16)))
                        i += 2 + len(m.group(0))
                        continue
                if nxt == "0":
                    m = re.match(r"[0-7]{1,3}", text[i + 2 : i + 5])
                    if m:
                        out.append(chr(int(m.group(0), 8) & 0xFF))
                        i += 2 + len(m.group(0))
                        continue
                if nxt in simple:
                    out.append(simple[nxt])
                    i += 2
                    continue
            out.append(c)
            i += 1
        return "".join(out)

    def _echo(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        newline, escapes = True, False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            newline = newline and "n" not in args[0]
            escapes = escapes or "e" in args[0]
            args = args[1:]
        text = " ".join(args)
        if escapes:
            text = self._unescape(text)
        return Out(text + ("\n" if newline else ""))

    def _printf(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if not args:
            return Out(stderr="printf: usage: printf [-v var] format [arguments]\n", status=2)
        fmt, values = args[0], list(args[1:])

        def repl(_m: re.Match[str]) -> str:
            return values.pop(0) if values else ""

        return Out(self._unescape(re.sub(r"%[-0-9.]*[sdbx]", repl, fmt)))

    def _touch(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        err = []
        for f in (a for a in args if not a.startswith("-")):
            path = self._path(f)
            if not self.fs.exists(path):
                e = self.fs.write(path, "")
                if e:
                    err.append(f"touch: cannot touch '{f}': {e.split(': ', 1)[-1]}\n")
        return Out(stderr="".join(err), status=1 if err else 0)

    def _mkdir(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        flags, paths = self._flags(args)
        err = [
            f"mkdir: {e}\n"
            for p in paths
            if (e := self.fs.mkdir(self._path(p), parents="p" in flags or "--parents" in flags))
        ]
        return Out(stderr="".join(err), status=1 if err else 0)

    def _rm(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        flags, paths = self._flags(args)
        recursive = bool({"r", "R", "--recursive"} & flags)
        force = "f" in flags or "--force" in flags
        err = []
        for p in paths:
            path = self._path(p)
            if path == "/" and recursive:
                return Out(
                    stderr="rm: it is dangerous to operate recursively on '/'\n"
                    "rm: use --no-preserve-root to override this failsafe\n",
                    status=1,
                )
            e = self.fs.remove(path, recursive=recursive)
            if e and not (force and "No such file" in e):
                err.append(f"rm: {e}\n")
        return Out(stderr="".join(err), status=1 if err else 0)

    def _rmdir(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        for p in (a for a in args if not a.startswith("-")):
            path = self._path(p)
            if self.fs.is_dir(path) and not self.fs.listdir(path):
                self.fs.remove(path, recursive=True)
        return Out()

    def _cp(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        _, paths = self._flags(args)
        if len(paths) < 2:
            return Out(stderr="cp: missing destination file operand\n", status=1)
        src, dst = self._path(paths[0]), self._path(paths[-1])
        content = self.fs.read(src)
        if content is None:
            return Out(stderr=f"cp: cannot stat '{paths[0]}': No such file or directory\n", status=1)
        if self.fs.is_dir(dst):
            dst = posixpath.join(dst, posixpath.basename(src))
        e = self.fs.write(dst, content, downloaded=self.fs.files[src].downloaded)
        return Out(stderr=f"cp: {e}\n" if e else "", status=1 if e else 0)

    def _mv(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        res = self._cp(args, stdin, run, depth)
        if res.status == 0:
            _, paths = self._flags(args)
            self.fs.remove(self._path(paths[0]))
        return res

    def _chmod(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if len(args) < 2:
            return Out(stderr="chmod: missing operand\n", status=1)
        mode = next((a for a in args if not a.startswith("-") or re.fullmatch(r"-[rwxXst]+", a)), "")
        executable = "x" in mode or bool(re.fullmatch(r"[0-7]*[1357][0-7]{0,2}", mode))
        err = []
        for f in args[args.index(mode) + 1 :] if mode in args else []:
            if f.startswith("-"):
                continue
            if not self.fs.set_executable(self._path(f), executable):
                err.append(f"chmod: cannot access '{f}': No such file or directory\n")
        return Out(stderr="".join(err), status=1 if err else 0)

    def _lsattr(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        files = [a for a in args if not a.startswith("-")] or ["."]
        return Out("".join(f"--------------e------- {f}\n" for f in files))

    def _find(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        base = self._path(args[0]) if args and not args[0].startswith("-") else self.cwd
        prefix = base.rstrip("/") + "/"
        hits = sorted(p for p in (*self.fs.dirs, *self.fs.files) if p == base or p.startswith(prefix))
        return Out("".join(h + "\n" for h in hits[:200]))

    def _du(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(f"4.0K\t{args[-1] if args and not args[-1].startswith('-') else '.'}\n")

    def _file(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        out = []
        for f in (a for a in args if not a.startswith("-")):
            content = self.fs.read(self._path(f))
            if content is None:
                out.append(f"{f}: cannot open `{f}' (No such file or directory)\n")
            elif content.startswith("\x7fELF"):
                out.append(
                    f"{f}: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped\n"
                )
            elif content.startswith("#!"):
                out.append(f"{f}: POSIX shell script, ASCII text executable\n")
            else:
                out.append(f"{f}: ASCII text\n" if content else f"{f}: empty\n")
        return Out("".join(out))

    def _stat(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        out = []
        for f in (a for a in args if not a.startswith("-")):
            path = self._path(f)
            if not self.fs.exists(path):
                return Out(stderr=f"stat: cannot statx '{f}': No such file or directory\n", status=1)
            size = len(self.fs.read(path) or "")
            out.append(f"  File: {f}\n  Size: {size}\t\tBlocks: 8          IO Block: 4096\n")
        return Out("".join(out))

    def _tee(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        flags, files = self._flags(args)
        for f in files:
            self._redirect_write(f, stdin, "a" in flags, run)
        return Out(stdin)

    def _crontab(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if "-l" in args:
            if self.crontab is None:
                return Out(stderr=f"no crontab for {self.username}\n", status=1)
            return Out(self.crontab)
        if "-r" in args:
            self.crontab = None
            return Out()
        if "-e" in args:
            return Out(stderr="no crontab for root - using an empty one\ncrontab: no changes made to crontab\n")
        files = [a for a in args if not a.startswith("-") or a == "-"]
        if files == ["-"] or (not files and stdin):
            self.crontab = stdin
        elif files:
            content = self.fs.read(self._path(files[0]))
            if content is None:
                return Out(stderr=f"{files[0]}: No such file or directory\n", status=1)
            self.crontab = content
        if self.crontab and len(self.crontab) >= 16:
            run.payloads.append(("shell-crontab", _to_bytes(self.crontab)))
        return Out()

    def _passwd(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if "--stdin" in args or stdin:
            return Out("passwd: password updated successfully\n")
        return Out(stderr="passwd: Authentication token manipulation error\npasswd: password unchanged\n", status=10)

    def _systemctl(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        units = [a for a in args[1:] if not a.startswith("-")]
        if args and args[0] == "status" and units:
            return Out(stderr=f"Unit {units[0]}.service could not be found.\n", status=4)
        return Out()

    def _ufw(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if args and args[0] == "disable":
            return Out("Firewall stopped and disabled on system startup\n")
        return Out("Status: inactive\n")

    def _apt(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(
            stderr="E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1873 (unattended-upgr)\n"
            "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?\n",
            status=100,
        )

    def _archive(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        files = [a for a in args if not a.startswith("-") and "." in a]
        missing = [f for f in files[:1] if not self.fs.exists(self._path(f))]
        if missing:
            return Out(stderr=f"{missing[0]}: Cannot open: No such file or directory\n", status=2)
        return Out()

    def _dd(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        return Out(stderr="0+0 records in\n0+0 records out\n0 bytes copied, 0.000112 s, 0.0 kB/s\n")

    # ------------------------------------------------------------------ text tools (safe, literal)

    def _input_text(self, files: list[str], stdin: str) -> tuple[str, str]:
        if not files:
            return stdin, ""
        out, err = [], []
        for f in files:
            content = self.fs.read(self._path(f))
            if content is None:
                err.append(f"{f}: No such file or directory\n")
            else:
                out.append(content)
        return "".join(out), "".join(err)

    def _grep(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        flags: set[str] = set()
        rest: list[str] = []
        for a in args:
            if a.startswith("-") and len(a) > 1 and not rest:
                flags.update(a[1:])
            else:
                rest.append(a)
        if not rest:
            return Out(stderr="Usage: grep [OPTION]... PATTERNS [FILE]...\n", status=2)
        pattern, files = rest[0], rest[1:]
        text, err = self._input_text(files, stdin)
        ignore_case = "i" in flags
        alternatives = re.split(r"\\\||\|", pattern) if ("E" in flags or "\\|" in pattern) else [pattern]

        def matches(line: str) -> bool:
            hay = line.lower() if ignore_case else line
            for alt in alternatives:
                needle = alt.lower() if ignore_case else alt
                anchored_start, anchored_end = needle.startswith("^"), needle.endswith("$")
                needle = needle.lstrip("^").rstrip("$")
                if anchored_start and anchored_end and hay == needle:
                    return True
                if anchored_start and not anchored_end and hay.startswith(needle):
                    return True
                if anchored_end and not anchored_start and hay.endswith(needle):
                    return True
                if not anchored_start and not anchored_end and needle in hay:
                    return True
            return False

        lines = [ln for ln in text.splitlines() if matches(ln) != ("v" in flags)]
        if "c" in flags:
            return Out(f"{len(lines)}\n", err, 0 if lines else 1)
        return Out("".join(ln + "\n" for ln in lines), err, 0 if lines else 1)

    def _wc(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        flags, files = self._flags(args)
        text, err = self._input_text(files, stdin)
        counts = {"l": text.count("\n"), "w": len(text.split()), "c": len(text.encode("utf-8"))}
        selected = [k for k in "lwc" if k in flags] or ["l", "w", "c"]
        if len(selected) == 1:
            return Out(f"{counts[selected[0]]}\n", err)
        return Out(" ".join(f"{counts[k]:>7}" for k in selected) + "\n", err)

    @staticmethod
    def _count_arg(args: list[str], default: int = 10) -> tuple[int, bool, list[str]]:
        """Parse ``-n N`` / ``-N`` / ``-c N``. Returns (count, count_is_bytes, files)."""
        n, by_bytes, files, i = default, False, [], 0
        while i < len(args):
            a = args[i]
            if a in ("-n", "-c") and i + 1 < len(args):
                n = int(args[i + 1].lstrip("+-")) if args[i + 1].lstrip("+-").isdigit() else default
                by_bytes = a == "-c"
                i += 2
                continue
            if re.fullmatch(r"-[nc]?\d+", a):
                by_bytes = a.startswith("-c")
                n = int(a.lstrip("-nc"))
            elif not a.startswith("-"):
                files.append(a)
            i += 1
        return abs(n), by_bytes, files

    def _head(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        n, by_bytes, files = self._count_arg(args)
        text, err = self._input_text(files, stdin)
        if by_bytes:
            return Out(text[:n], err)
        return Out("".join(ln + "\n" for ln in text.splitlines()[:n]), err)

    def _tail(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        n, by_bytes, files = self._count_arg(args)
        text, err = self._input_text(files, stdin)
        if by_bytes:
            return Out(text[-n:] if n else "", err)
        lines = text.splitlines()
        return Out("".join(ln + "\n" for ln in lines[-n:] if n), err)

    def _sort(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        flags, files = self._flags(args)
        text, err = self._input_text(files, stdin)
        lines = sorted(text.splitlines(), reverse="r" in flags)
        if "u" in flags:
            lines = list(dict.fromkeys(lines))
        return Out("".join(ln + "\n" for ln in lines), err)

    def _uniq(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        out: list[str] = []
        for ln in stdin.splitlines():
            if not out or out[-1] != ln:
                out.append(ln)
        return Out("".join(ln + "\n" for ln in out))

    def _cut(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        delim, fields, files, i = "\t", "1", [], 0
        while i < len(args):
            a = args[i]
            if a.startswith("-d"):
                delim = a[2:] or (args[i + 1] if i + 1 < len(args) else "\t")
                i += 1 if a[2:] else 2
                continue
            if a.startswith("-f"):
                fields = a[2:] or (args[i + 1] if i + 1 < len(args) else "1")
                i += 1 if a[2:] else 2
                continue
            if not a.startswith("-"):
                files.append(a)
            i += 1
        text, err = self._input_text(files, stdin)
        wanted = [int(f) - 1 for f in re.findall(r"\d+", fields)] or [0]
        delim = delim[:1] or "\t"
        out = []
        for ln in text.splitlines():
            parts = ln.split(delim)
            out.append(delim.join(parts[w] for w in wanted if w < len(parts)))
        return Out("".join(o + "\n" for o in out), err)

    def _awk(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        program = next((a for a in args if not a.startswith("-")), "")
        files = [a for a in args if not a.startswith("-") and a != program]
        text, err = self._input_text(files, stdin)
        m = re.fullmatch(r"\s*\{\s*print\s+\$(\d+)\s*\}\s*", program)
        if not m:
            return Out(text, err)
        idx = int(m.group(1))
        out = []
        for ln in text.splitlines():
            parts = ln.split()
            out.append(ln if idx == 0 else (parts[idx - 1] if idx - 1 < len(parts) else ""))
        return Out("".join(o + "\n" for o in out), err)

    def _base64(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        flags, files = self._flags(args)
        text, err = self._input_text(files, stdin)
        if err:
            return Out(stderr=f"base64: {err}", status=1)
        if "d" in flags or "--decode" in flags:
            try:
                decoded = base64.b64decode("".join(text.split()), validate=False)
            except (binascii.Error, ValueError):
                return Out(stderr="base64: invalid input\n", status=1)
            if len(decoded) >= 16:
                run.payloads.append(("shell-base64", decoded))
            return Out(decoded.decode("latin-1"))
        encoded = base64.b64encode(_to_bytes(text)).decode("ascii")
        return Out("\n".join(encoded[i : i + 76] for i in range(0, len(encoded), 76)) + "\n")

    def _hashsum(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        algo = run.commands[-1].program.replace("sum", "") if run.commands else "md5"
        files = [a for a in args if not a.startswith("-")]
        out, err = [], []
        for f in files or ["-"]:
            content = stdin if f == "-" else self.fs.read(self._path(f))
            if content is None:
                err.append(f"{algo}sum: {f}: No such file or directory\n")
                continue
            out.append(f"{hashlib.new(algo, _to_bytes(content)).hexdigest()}  {f}\n")
        return Out("".join(out), "".join(err), 1 if err else 0)

    # ------------------------------------------------------------------ "network" (never real)

    def _fake_download(self, url: str, local: str | None, run: _Run) -> tuple[str, int]:
        """Create a fake file for ``url``. Returns (local name, fake size). Nothing is fetched."""
        run.add_url(url)
        name = local or posixpath.basename(url.split("?", 1)[0].rstrip("/")) or "index.html"
        size = self.rng.randint(800, 2_400_000)
        if name.endswith(".sh"):
            content = "#!/bin/sh\n"
        else:
            content = "\x7fELF\x01\x01\x01" + "".join(chr(self.rng.randint(0, 255)) for _ in range(64))
        if name not in ("-", "/dev/null"):
            self.fs.write(self._path(name), content, downloaded=True)
        return name, size

    @staticmethod
    def _with_scheme(target: str, default: str = "http") -> str:
        return target if "://" in target else f"{default}://{target}"

    def _wget(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        output_doc: str | None = None
        quiet = False
        urls: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-O", "--output-document") and i + 1 < len(args):
                output_doc = args[i + 1]
                i += 2
                continue
            if a.startswith("--output-document="):
                output_doc = a.split("=", 1)[1]
            elif a.startswith("-") and not a.startswith("--") and "O" in a:
                quiet = quiet or "q" in a
                tail = a[a.index("O") + 1 :]
                if tail:
                    output_doc = tail
                elif i + 1 < len(args):
                    output_doc = args[i + 1]
                    i += 1
            elif a in ("-P", "-o", "-t", "-T", "--tries", "--timeout", "-U", "--user-agent"):
                i += 1
            elif a.startswith("-"):
                quiet = quiet or a in ("-q", "--quiet") or (not a.startswith("--") and "q" in a)
            else:
                urls.append(self._with_scheme(a))
            i += 1
        if not urls:
            return Out(stderr="wget: missing URL\nUsage: wget [OPTION]... [URL]...\n", status=1)
        log: list[str] = []
        for url in urls:
            to_stdout = output_doc == "-"
            name, size = self._fake_download(url, None if to_stdout else output_doc, run)
            host = re.sub(r"^[a-z]+://", "", url).split("/", 1)[0]
            now = self._now()
            if not quiet:
                log.append(
                    f"--{now:%Y-%m-%d %H:%M:%S}--  {url}\nConnecting to {host}... connected.\n"
                    "HTTP request sent, awaiting response... 200 OK\n"
                    f"Length: {size} ({size / 1024:.1f}K) [application/octet-stream]\n"
                    f"Saving to: '{name if not to_stdout else 'STDOUT'}'\n\n"
                    f"{name[:20]:<20} 100%[===================>] {size / 1024:7.2f}K  --.-KB/s    in 0.1s\n\n"
                    f"{now:%Y-%m-%d %H:%M:%S} (12.4 MB/s) - '{name}' saved [{size}/{size}]\n\n"
                )
        return Out(stderr="".join(log))

    def _curl(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        output: str | None = None
        remote_name = silent = False
        urls: list[str] = []
        takes_value = {
            "-o",
            "--output",
            "-X",
            "--request",
            "-d",
            "--data",
            "--data-binary",
            "-H",
            "--header",
            "-A",
            "--user-agent",
            "-u",
            "--user",
            "-x",
            "--proxy",
            "-m",
            "--max-time",
            "--connect-timeout",
            "-e",
            "--referer",
            "-b",
            "-c",
            "-F",
            "--retry",
        }
        i = 0
        while i < len(args):
            a = args[i]
            if a in takes_value and i + 1 < len(args):
                if a in ("-o", "--output"):
                    output = args[i + 1]
                i += 2
                continue
            if a.startswith("-") and not a.startswith("--"):
                silent = silent or "s" in a
                remote_name = remote_name or "O" in a
                if a.endswith("o") and i + 1 < len(args):
                    output = args[i + 1]
                    i += 1
            elif a.startswith("--"):
                silent = silent or a == "--silent"
                remote_name = remote_name or a == "--remote-name"
            else:
                urls.append(self._with_scheme(a))
            i += 1
        if not urls:
            return Out(stderr="curl: try 'curl --help' or 'curl --manual' for more information\n", status=2)
        progress = []
        for url in urls:
            if output or remote_name:
                _, size = self._fake_download(url, output, run)
                if not silent:
                    progress.append(
                        "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
                        "                                 Dload  Upload   Total   Spent    Left  Speed\n"
                        f"100 {size:>6}  100 {size:>6}    0     0   981k      0 --:--:-- --:--:-- --:--:--  981k\n"
                    )
            else:
                run.add_url(url)
        return Out(stderr="".join(progress))

    def _tftp(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        remote = local = host = None
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-r" and i + 1 < len(args):
                remote = args[i + 1]
                i += 2
                continue
            if a == "-l" and i + 1 < len(args):
                local = args[i + 1]
                i += 2
                continue
            if a == "-c" and i + 2 < len(args):
                remote = args[i + 2]
                i += 3
                continue
            if not a.startswith("-") and host is None:
                host = a
            i += 1
        if host and remote:
            self._fake_download(f"tftp://{host}/{remote}", local or posixpath.basename(remote), run)
            return Out()
        return Out(stderr="BusyBox v1.30.1 multi-call binary.\n\nUsage: tftp [OPTIONS] HOST [PORT]\n", status=1)

    def _ftpget(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        positional, i = [], 0
        while i < len(args):
            if args[i] in ("-u", "-p", "-P") and i + 1 < len(args):
                i += 2
                continue
            if not args[i].startswith("-"):
                positional.append(args[i])
            i += 1
        if len(positional) >= 3:
            host, local, remote = positional[:3]
            self._fake_download(f"ftp://{host}/{remote.lstrip('/')}", local, run)
            return Out()
        return Out(stderr="Usage: ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE\n", status=1)

    def _outbound(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        """ssh/nc/ping/scp etc.: pretend the network is unreachable. Nothing is sent."""
        name = run.commands[-1].program if run.commands else "nc"
        target = next((a for a in args if not a.startswith("-") and not a.isdigit()), "")
        target = target.split("@")[-1].split(":")[0]
        if name == "ping":
            return Out(stderr="ping: connect: Network is unreachable\n", status=2)
        if name in ("ssh", "scp", "rsync"):
            return Out(stderr=f"ssh: connect to host {target} port 22: Network is unreachable\n", status=255)
        return Out(status=1)

    # ------------------------------------------------------------------ interpreters / nested shells

    def _sh(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if depth >= MAX_DEPTH:
            return Out()
        if "-c" in args:
            idx = args.index("-c")
            script = args[idx + 1] if idx + 1 < len(args) else ""
            return Out(self._run_script(script, run, depth + 1, ""))
        files = [a for a in args if not a.startswith("-")]
        if files:
            content = self.fs.read(self._path(files[0]))
            if content is None:
                return Out(stderr=f"sh: 0: cannot open {files[0]}: No such file\n", status=2)
            if self.fs.files[self._path(files[0])].downloaded:
                return Out()
            return Out(self._run_script(content, run, depth + 1, ""))
        if stdin.strip():
            run.payloads.append(("shell-stdin-script", _to_bytes(stdin)))
            for url in extract_urls(stdin):
                run.add_url(url)
            return Out(self._run_script(stdin, run, depth + 1, ""))
        return Out()

    def _source(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if not args:
            return Out(stderr="-bash: source: filename argument required\n", status=2)
        return self._sh(args[:1], "", run, depth)

    def _interpreter(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if stdin.strip() or any(a in ("-c", "-e") for a in args):
            code = stdin or " ".join(args)
            for url in extract_urls(code):
                run.add_url(url)
            if len(code) >= 16:
                run.payloads.append(("shell-interpreter", _to_bytes(code)))
        if "--version" in args or "-V" in args:
            return Out("Python 3.10.12\n")
        return Out()

    def _busybox(self, args: list[str], stdin: str, run: _Run, depth: int) -> Out:
        if not args:
            return Out(
                "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"
                "BusyBox is copyrighted by many authors between 1998-2015.\n"
                "Licensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\n"
                "Usage: busybox [function [arguments]...]\n"
            )
        applet = args[0]
        if applet in BUSYBOX_APPLETS and applet in self._handlers:
            run.commands.append(ExecutedCommand(applet, args[:64], True))
            return self._handlers[applet](args[1:], stdin, run, depth)
        return Out(stderr=f"{applet}: applet not found\n", status=127)

"""The honeypot must never execute anything, spawn processes or connect out.

Two complementary checks:

1. static: walk the AST of every module in ``honeyintel.sensors`` and fail on
   imports/calls of process, code-execution or outbound-network APIs;
2. dynamic: make every such API raise, then drive the fake shell with
   commands that would touch the OS or network in a real shell, and verify
   nothing happened (no exception from the tripwires, no file created).
"""

from __future__ import annotations

import ast
import os
import socket
import subprocess
import time
from pathlib import Path

import pytest

import honeyintel.sensors as sensors_pkg
from honeyintel.config import ShellConfig
from honeyintel.sensors.fakeshell import FakeShell

SENSOR_DIR = Path(sensors_pkg.__file__).parent

FORBIDDEN_MODULES = {
    "subprocess",
    "socket",
    "pty",
    "ctypes",
    "multiprocessing",
    "urllib.request",
    "http.client",
    "http.server",
    "requests",
    "ftplib",
    "telnetlib",
    "smtplib",
    "paramiko",
    "xmlrpc",
}


def _forbidden(module: str) -> bool:
    return any(module == m or module.startswith(m + ".") for m in FORBIDDEN_MODULES)


FORBIDDEN_ATTRS = {
    "system",
    "popen",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnv",
    "spawnve",
    "spawnvp",
    "execl",
    "execle",
    "execlp",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "fork",
    "forkpty",
    "create_subprocess_exec",
    "create_subprocess_shell",
    "open_connection",
    "create_connection",
    "connect",
    "urlopen",
    "startfile",
}
FORBIDDEN_NAMES = {"eval", "exec", "compile", "__import__"}


def _violations(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _forbidden(alias.name):
                    found.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            names = [f"{node.module}.{a.name}" for a in node.names]
            if _forbidden(node.module) or any(_forbidden(n) for n in names):
                found.append(f"from {node.module} import ...")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in FORBIDDEN_NAMES:
                found.append(f"call {func.id}()")
            if isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_ATTRS:
                found.append(f"call .{func.attr}()")
    return found


@pytest.mark.parametrize("module", sorted(p.name for p in SENSOR_DIR.glob("*.py")))
def test_sensor_modules_have_no_dangerous_apis(module: str) -> None:
    assert _violations(SENSOR_DIR / module) == []


def test_static_scanner_detects_violations(tmp_path: Path) -> None:
    bad = tmp_path / "bad.py"
    bad.write_text(
        "import subprocess\nimport os\nfrom http import client\nos.system('x')\neval('1')\n", encoding="utf-8"
    )
    assert len(_violations(bad)) == 4


@pytest.fixture
def tripwires(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    def trip(name: str):  # type: ignore[no-untyped-def]
        def _raise(*args, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(name)
            raise AssertionError(f"fake shell called {name}")

        return _raise

    monkeypatch.setattr(subprocess, "Popen", trip("subprocess.Popen"))
    monkeypatch.setattr(subprocess, "run", trip("subprocess.run"))
    monkeypatch.setattr(os, "system", trip("os.system"))
    monkeypatch.setattr(os, "popen", trip("os.popen"))
    monkeypatch.setattr(socket.socket, "connect", trip("socket.connect"))
    monkeypatch.setattr(socket, "create_connection", trip("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", trip("socket.getaddrinfo"))
    return calls


def test_shell_input_never_reaches_the_os(tripwires: list[str], tmp_path: Path) -> None:
    canary = tmp_path / "canary"
    sh = FakeShell(ShellConfig())
    lines = [
        f"touch {canary.as_posix()}",
        f"echo pwned > {canary.as_posix()}",
        f"mkdir -p {tmp_path.as_posix()}/newdir",
        "rm -rf /",
        "id; uname -a",
        "sh -c 'whoami'",
        "bash -c 'echo nested'",
        "echo $(id)",
        "python3 -c 'print(1)'",
        "perl -e 'print 1'",
        "wget http://example.com/file.txt",
        "curl -o page.html http://example.com/",
        "nc example.com 80",
        "ssh user@example.com",
        "ping -c 1 example.com",
        "kill -9 1",
        "shutdown -h now",
        "reboot",
    ]
    for line in lines:
        sh.execute(line)
    assert tripwires == []
    assert not canary.exists()
    assert not (tmp_path / "newdir").exists()


def test_downloads_are_recorded_not_fetched(tripwires: list[str]) -> None:
    sh = FakeShell(ShellConfig())
    res = sh.execute("cd /tmp; wget http://example.com/tool.bin; curl -O https://example.org/x.tar.gz")
    assert res.urls == ["http://example.com/tool.bin", "https://example.org/x.tar.gz"]
    assert "saved" in res.output
    assert sh.fs.files["/tmp/tool.bin"].downloaded
    assert tripwires == []


def test_sleep_does_not_block() -> None:
    sh = FakeShell(ShellConfig())
    started = time.monotonic()
    sh.execute("sleep 600; sleep 600")
    assert time.monotonic() - started < 1.0


def test_recursion_is_bounded() -> None:
    sh = FakeShell(ShellConfig())
    sh.execute("echo 'sh x.sh' > x.sh")
    sh.execute("echo '#!/bin/sh' > /tmp/loop.sh; echo 'sh /tmp/loop.sh' >> /tmp/loop.sh")
    started = time.monotonic()
    sh.execute("sh /tmp/loop.sh")
    sh.execute("echo $(echo $(echo $(echo $(echo deep))))")
    assert time.monotonic() - started < 2.0


def test_command_budget_per_line() -> None:
    sh = FakeShell(ShellConfig(max_line_length=100_000))
    res = sh.execute("; ".join(["echo x"] * 1000))
    assert len(res.commands) <= 200


def test_grep_never_compiles_attacker_regex() -> None:
    sh = FakeShell(ShellConfig())
    started = time.monotonic()
    res = sh.execute("echo " + "a" * 3000 + " | grep -E '(a+)+$b'")
    assert time.monotonic() - started < 1.0
    assert res.output == ""

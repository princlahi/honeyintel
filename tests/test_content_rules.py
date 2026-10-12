"""Positive and negative cases for the content-inspecting rules.

Inputs are benign, admin-style commands and textbook test strings with reserved
example.com / example.org URLs - enough to prove each detector fires on the
behaviour it describes and stays quiet on look-alikes.
"""

from __future__ import annotations

import subprocess
import sys
from datetime import timedelta

import pandas as pd

from honeyintel.engine.context import DetectionContext
from honeyintel.engine.findings import Severity
from honeyintel.engine.normalize import normalize_record
from honeyintel.engine.rules.fingerprints import KnownBotRule, MiraiWordlistRule
from honeyintel.engine.rules.shell import (
    CryptominerRule,
    DefenseEvasionRule,
    IngressToolTransferRule,
    PersistenceRule,
)
from honeyintel.engine.rules.web import WebExploitRule, deobfuscate_log4j, is_log4shell, request_haystack
from honeyintel.engine.sessions import assign_sessions
from tests.conftest import BASE, Builder

IP = "192.0.2.77"


def ctx_of(builder: Builder) -> DetectionContext:
    df = pd.DataFrame([normalize_record(e) for e in builder.events])
    df["attacker_session"] = assign_sessions(df, 30)
    return DetectionContext.from_events(df)


def shell_ctx(lines: list[str]) -> DetectionContext:
    b = Builder()
    b.commands(IP, lines, BASE)
    return ctx_of(b)


# --------------------------------------------------------------------------- post-login


def test_persistence_techniques_detected() -> None:
    ctx = shell_ctx(
        [
            "mkdir -p ~/.ssh",
            "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnly admin@example' >> ~/.ssh/authorized_keys",
            "echo '0 3 * * * /usr/local/bin/backup.sh' | crontab -",
            "useradd -m backupuser",
            "echo 'export EDITOR=vim' >> ~/.bashrc",
            "systemctl enable backup.service",
            "echo 'svc:newpass' | chpasswd",
        ]
    )
    findings = PersistenceRule().run(ctx)
    assert {f.technique_id for f in findings} == {
        "T1098.004",
        "T1053.003",
        "T1136.001",
        "T1546.004",
        "T1543.002",
        "T1098",
    }
    assert all(f.severity == Severity.HIGH and f.ips == [IP] for f in findings)


def test_persistence_ignores_reads() -> None:
    ctx = shell_ctx(["crontab -l", "cat /etc/passwd", "cat /etc/init.d/ssh", "ls ~/.ssh"])
    assert PersistenceRule().run(ctx) == []


def test_defense_evasion_detected() -> None:
    ctx = shell_ctx(["history -c", "unset HISTFILE", "ufw disable", "setenforce 0"])
    assert {f.technique_id for f in DefenseEvasionRule().run(ctx)} == {"T1070.003", "T1562.004", "T1562.001"}
    assert DefenseEvasionRule().run(shell_ctx(["history", "ufw status"])) == []


def test_download_and_execute_is_high() -> None:
    ctx = shell_ctx(["cd /tmp", "wget http://example.com/tool.bin", "chmod +x tool.bin", "./tool.bin"])
    (finding,) = IngressToolTransferRule().run(ctx)
    assert finding.severity == Severity.HIGH and finding.details["executed"] is True
    assert finding.details["urls"] == ["http://example.com/tool.bin"]
    assert "never fetched" in finding.explanation


def test_download_without_execution_is_medium() -> None:
    (finding,) = IngressToolTransferRule().run(shell_ctx(["curl -O https://example.org/readme.txt"]))
    assert finding.severity == Severity.MEDIUM and finding.details["executed"] is False
    assert IngressToolTransferRule().run(shell_ctx(["ls -la", "cat notes.txt"])) == []


def test_cryptominer_with_hardware_profiling() -> None:
    (finding,) = CryptominerRule().run(shell_ctx(["nproc", "./xmrig --version"]))
    assert finding.technique_id == "T1496" and finding.details["hardware_profiling"] is True
    assert CryptominerRule().run(shell_ctx(["nproc", "cat /proc/cpuinfo"])) == []  # profiling alone is not mining


# --------------------------------------------------------------------------- web


def http_ctx(requests: list[tuple[str, str, str]]) -> DetectionContext:
    b = Builder()
    for i, (path, query, body) in enumerate(requests):
        at = BASE + timedelta(seconds=i)
        sess = f"s{i}"
        b.add(
            IP,
            "http",
            "http.request",
            at,
            sess,
            80,
            method="GET",
            path=path,
            query=query,
            version="HTTP/1.1",
            headers={"user-agent": "unit"},
            user_agent="unit",
            body=body,
            body_size=len(body),
            status=404,
            route="not_found",
        )
    return ctx_of(b)


def test_web_generic_signatures() -> None:
    ctx = http_ctx(
        [("/download", "file=..%2F..%2F..%2Fetc%2Fpasswd", ""), ("/search", "q=%3Cscript%3Ex%3C%2Fscript%3E", "")]
    )
    families = {f.details["family"] for f in WebExploitRule().run(ctx)}
    assert families == {"path_traversal", "xss"}


def test_web_benign_requests_are_quiet() -> None:
    ctx = http_ctx([("/", "", ""), ("/products", "page=2&sort=price", ""), ("/login", "", "username=alice&password=x")])
    assert WebExploitRule().run(ctx) == []


def test_haystack_decodes_and_lookup_reduction() -> None:
    row = pd.Series(
        {
            "http_path": "/a%2520b",
            "http_query": "x=%2541",
            "http_body": "c%3Dd",
            "http_headers": {"host": "h", "x-test": "v%20w"},
        }
    )
    hay = request_haystack(row)
    assert "/a b?x=A" in hay and "c=d" in hay and "v w" in hay and "host" not in hay
    assert deobfuscate_log4j("${lower:A}${upper:b}${env:NOPE:-c}${::-d}") == "abcd"
    assert not is_log4shell("plain text ${lower:x} without a lookup")
    assert not is_log4shell("no template at all")


# --------------------------------------------------------------------------- bot fingerprints


def test_mirai_wordlist_and_busybox_check() -> None:
    b = Builder()
    end = b.logins(
        IP,
        [("root", "xc3511"), ("root", "vizxv"), ("admin", "admin"), ("root", "root"), ("support", "support")],
        BASE,
        sensor="telnet",
    )
    b.commands(IP, ["/bin/busybox ABCDE"], end)
    ctx = ctx_of(b)
    (wordlist,) = MiraiWordlistRule().run(ctx)
    assert wordlist.technique_id == "T1584.005" and wordlist.details["share"] == 1.0
    names = {f.details["fingerprint"] for f in KnownBotRule().run(ctx)}
    assert "Mirai-family busybox check" in names


def test_generic_default_credentials_are_not_mirai() -> None:
    b = Builder()
    b.logins(IP, [("root", "root"), ("admin", "admin"), ("root", "123456"), ("support", "support")], BASE)
    b.commands(IP, ["busybox echo hi"], BASE + timedelta(minutes=1))
    ctx = ctx_of(b)
    assert MiraiWordlistRule().run(ctx) == []  # no IoT-specific pair
    assert not [f for f in KnownBotRule().run(ctx) if f.details["fingerprint"] == "Mirai-family busybox check"]


# --------------------------------------------------------------------------- image hygiene


def test_sensor_path_never_imports_analysis_stack() -> None:
    code = (
        "import sys, honeyintel.cli, honeyintel.sensors.runner, honeyintel.sensors.ssh, "
        "honeyintel.sensors.web, honeyintel.sensors.telnet; "
        "print(','.join(m for m in ('pandas','numpy','sklearn','sqlalchemy','streamlit','jinja2') if m in sys.modules))"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip()
    assert out == "", f"sensor import path pulled in: {out}"

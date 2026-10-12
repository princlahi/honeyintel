"""Behaviour of the scripted fake shell (all output is canned / in-memory)."""

from __future__ import annotations

import pytest

from honeyintel.config import ShellConfig
from honeyintel.sensors.fakeshell import FakeShell, extract_redirects, split_commands, tokenize


@pytest.fixture
def sh() -> FakeShell:
    return FakeShell(
        ShellConfig(hostname="box1", cpu_count=4), username="root", client_ip="192.0.2.7", clock=lambda: 1_790_000_000.0
    )


def out(sh: FakeShell, line: str) -> str:
    return sh.execute(line).output


def test_identity_and_system_info(sh: FakeShell) -> None:
    assert out(sh, "whoami") == "root\n"
    assert out(sh, "id").startswith("uid=0(root)")
    assert "box1" in out(sh, "uname -a")
    assert out(sh, "uname -m") == "x86_64\n"
    assert out(sh, "uname -snr").startswith("Linux box1")
    assert out(sh, "nproc") == "4\n"
    assert out(sh, "hostname") == "box1\n"
    assert "192.0.2.7" in out(sh, "w")
    assert "Mem:" in out(sh, "free -m")
    assert "Mem:" in out(sh, "free -h")
    assert "Filesystem" in out(sh, "df -h")
    assert "CPU(s):                  4" in out(sh, "lscpu")
    assert "PID" in out(sh, "ps aux")
    assert "eth0" in out(sh, "ifconfig") and "eth0" in out(sh, "ip a") and "default" in out(sh, "ip route")
    assert "LISTEN" in out(sh, "netstat -tulpn")
    assert "Ubuntu" in out(sh, "lsb_release -a") and "kvm" in out(sh, "hostnamectl")
    assert out(sh, "getconf LONG_BIT") == "64\n" and out(sh, "arch") == "x86_64\n"
    assert "up 41 days" in out(sh, "uptime")
    assert "QEMU" in out(sh, "dmidecode") and "Ethernet" in out(sh, "lspci")


def test_pipes_and_text_tools(sh: FakeShell) -> None:
    assert out(sh, "cat /proc/cpuinfo | grep 'model name' | wc -l") == "4\n"
    assert out(sh, "cat /proc/cpuinfo | grep -c processor") == "4\n"
    assert out(sh, "echo a b c | awk '{print $2}'") == "b\n"
    assert out(sh, "cat /etc/passwd | cut -d: -f1 | head -n 2") == "root\ndaemon\n"
    assert out(sh, "cat /etc/passwd | tail -1").startswith("ubuntu")
    assert out(sh, "printf 'b\\na\\nb\\n' | sort | uniq") == "a\nb\n"
    assert out(sh, "echo HELLO | grep -i hello") == "HELLO\n"
    assert out(sh, "echo abc | grep -v abc") == ""
    assert out(sh, "echo abcdef | head -c 3") == "abc"
    assert out(sh, "echo hello | base64") == "aGVsbG8K\n"
    assert out(sh, "echo aGVsbG8K | base64 -d") == "hello\n"
    assert out(sh, "echo hi | md5sum").endswith("  -\n")
    assert out(sh, "echo one two | wc -w") == "2\n"


def test_control_operators_and_expansion(sh: FakeShell) -> None:
    assert out(sh, "true && echo yes") == "yes\n"
    assert out(sh, "false && echo no") == ""
    assert out(sh, "false || echo fallback") == "fallback\n"
    assert out(sh, "echo $(whoami) at `hostname`") == "root at box1\n"
    assert out(sh, "echo $HOME ${USER}") == "/root root\n"
    assert out(sh, "echo '$HOME'") == "$HOME\n"
    sh.execute("export GREETING=hi")
    assert out(sh, 'echo "$GREETING there"') == "hi there\n"
    assert out(sh, "nosuchcmd") == "-bash: nosuchcmd: command not found\n"
    assert out(sh, "nosuchcmd; echo $?").endswith("127\n")
    assert out(sh, "sudo whoami") == "root\n"
    assert out(sh, "for i in 1 2; do echo hi; done") == "hi\n"


def test_filesystem_overlay(sh: FakeShell) -> None:
    assert out(sh, "pwd") == "/root\n"
    sh.execute("cd /tmp")
    assert sh.prompt() == "root@box1:/tmp# "
    sh.execute("mkdir -p work/sub && touch work/a.txt && echo data > work/b.txt && echo more >> work/b.txt")
    assert out(sh, "cat work/b.txt") == "data\nmore\n"
    assert out(sh, "ls work") == "a.txt  b.txt  sub\n"
    assert "b.txt" in out(sh, "ls -la work")
    sh.execute("cp work/b.txt c.txt && mv c.txt d.txt")
    assert out(sh, "cat d.txt") == "data\nmore\n"
    assert out(sh, "rm work/a.txt; ls work") == "b.txt  sub\n"
    assert "No such file" in out(sh, "cat /nope")
    assert out(sh, "cat /nope 2>/dev/null") == ""
    assert "Is a directory" in out(sh, "cat /etc")
    assert "No such file" in out(sh, "cd /missing")
    assert "dangerous" in out(sh, "rm -rf /")
    assert "Read-only" in out(sh, "echo x > /proc/version")
    sh.execute("cd -")
    assert sh.cwd == "/root"
    assert sh.prompt() == "root@box1:~# "
    assert "ASCII text" in out(sh, "file /tmp/d.txt")
    assert "Size:" in out(sh, "stat /tmp/d.txt")
    assert "/tmp/work" in out(sh, "find /tmp")


def test_fs_overlay_is_capped() -> None:
    sh = FakeShell(ShellConfig(max_fs_bytes=100))
    res = sh.execute("echo " + "A" * 200 + " > /tmp/big")
    assert "No space left" in res.output


def test_redirect_capture_and_crontab(sh: FakeShell) -> None:
    res = sh.execute("echo 'line one of a longer text file' > /tmp/notes.txt")
    assert res.payloads and res.payloads[0][0] == "shell-redirect"
    assert "no crontab" in out(sh, "crontab -l")
    sh.execute("echo '0 * * * * echo tick' | crontab -")
    assert out(sh, "crontab -l") == "0 * * * * echo tick\n"
    sh.execute("crontab -r")
    assert "no crontab" in out(sh, "crontab -l")


def test_history_env_which_and_misc(sh: FakeShell) -> None:
    sh.execute("whoami")
    assert "whoami" in out(sh, "history")
    sh.execute("history -c")
    assert "whoami" not in out(sh, "history")
    assert "HOME=/root" in out(sh, "env")
    assert out(sh, "which ls") == "/bin/ls\n"
    assert out(sh, "which nothere") == ""
    assert "applet not found" in out(sh, "busybox ABCDEF")
    assert out(sh, "busybox echo hi") == "hi\n"
    assert "BusyBox" in out(sh, "busybox")
    assert "Authentication token" in out(sh, "passwd")
    assert out(sh, "date +%s") == "1790000000\n"
    assert "Could not get lock" in out(sh, "apt-get install vim")
    assert "Network is unreachable" in out(sh, "ping example.com")
    assert out(sh, "python3 --version") == "Python 3.10.12\n"
    assert "Unit" in out(sh, "systemctl status apache2")
    res = sh.execute("exit")
    assert res.exit and res.output == "logout\n"


def test_non_root_prompt_and_motd() -> None:
    sh = FakeShell(ShellConfig(hostname="h"), username="ubuntu")
    assert sh.prompt() == "ubuntu@h:~$ "
    assert "groups=1000(ubuntu)" in sh.execute("id").output
    assert "Welcome to Ubuntu" in sh.motd()


def test_line_and_output_caps() -> None:
    sh = FakeShell(ShellConfig(max_line_length=20, max_output_bytes=50))
    assert (
        sh.execute("echo " + "x" * 100).output == "echo " + "x" * 0 + "x" * 10 + "\n"
        or len(sh.execute("echo " + "x" * 100).output) <= 21
    )
    assert len(sh.execute("cat /proc/cpuinfo").output) <= 50
    assert sh.execute("   ").output == ""


def test_programs_recorded(sh: FakeShell) -> None:
    res = sh.execute("cd /tmp && ls -la | grep x; whoami")
    assert res.programs == ["cd", "ls", "grep", "whoami"]
    assert all(c.known for c in res.commands)


def test_lexer_helpers() -> None:
    parts = split_commands("a 'b;c' && d | e || f; g & h")
    assert [c for c, _ in parts] == [";", "&&", "||", ";", ";"]
    assert parts[1][1] == [" d ", " e "]
    clean, redirects = extract_redirects("cmd arg > out.txt 2>/dev/null 2>&1 < in")
    assert tokenize(clean) == ["cmd", "arg"]
    assert [(r.fd, r.op, r.target) for r in redirects] == [
        ("1", ">", "out.txt"),
        ("2", ">", "/dev/null"),
        ("2", ">&", "1"),
        ("0", "<", "in"),
    ]
    assert tokenize("unbalanced 'quote") == ["unbalanced", "'quote"]


def test_wget_to_stdout_creates_no_file(sh: FakeShell) -> None:
    """Regression: `wget -O-` / `-qO-` streams to stdout, so no file may appear in the fake fs."""
    res = sh.execute("cd /tmp; wget -qO- http://example.com/page.html; wget -O - http://example.com/b.txt")
    assert res.urls == ["http://example.com/page.html", "http://example.com/b.txt"]
    assert "/tmp/page.html" not in sh.fs.files and "/tmp/b.txt" not in sh.fs.files

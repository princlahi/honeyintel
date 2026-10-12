"""deploy/scripts/export-logs.sh - runs as root via sudo, so its input handling is tested."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "scripts" / "export-logs.sh"


def _bash() -> str | None:
    if sys.platform == "win32":  # Git for Windows' bash (not WSL's System32 bash.exe)
        candidate = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(candidate) if candidate.exists() else None
    return shutil.which("bash")


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not available")


def run(since: str | int, log_dir: Path) -> subprocess.CompletedProcess[bytes]:
    env = {**os.environ, "HONEYINTEL_LOG_DIR": log_dir.as_posix()}
    return subprocess.run([BASH, SCRIPT.as_posix(), str(since)], capture_output=True, env=env, check=False)  # type: ignore[list-item]


def members(archive: bytes) -> list[str]:
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
        return sorted(Path(name).name for name in tf.getnames())


def test_exports_only_logs_changed_since(tmp_path: Path) -> None:
    rotated = tmp_path / "events-20261001T000000000000.jsonl"
    rotated.write_text("{}\n")
    two_days_ago = time.time() - 2 * 86400
    os.utime(rotated, (two_days_ago, two_days_ago))
    (tmp_path / "events.jsonl").write_text("{}\n")
    (tmp_path / "events-20260901T000000000000.jsonl.gz").write_bytes(b"")
    (tmp_path / "notes.txt").write_text("not a log file")
    (tmp_path / "subdir").mkdir()
    (tmp_path / "subdir" / "events.jsonl").write_text("{}\n")

    everything = run(0, tmp_path)
    assert everything.returncode == 0, everything.stderr
    assert members(everything.stdout) == [
        "events-20260901T000000000000.jsonl.gz",
        "events-20261001T000000000000.jsonl",
        "events.jsonl",
    ]

    recent = run(int(time.time()) - 3600, tmp_path)
    assert recent.returncode == 0, recent.stderr
    assert members(recent.stdout) == ["events-20260901T000000000000.jsonl.gz", "events.jsonl"]


@pytest.mark.parametrize("bad", ["1;id", "$(id)", "`id`", "-1", "abc", "1 2", "1234567890123", ""])
def test_rejects_non_numeric_arguments(tmp_path: Path, bad: str) -> None:
    result = run(bad, tmp_path)
    if bad == "":  # empty means "everything" (default 0)
        assert result.returncode == 0
        return
    assert result.returncode == 2
    assert b"usage" in result.stderr
    assert result.stdout == b""


def test_missing_log_directory(tmp_path: Path) -> None:
    result = run(0, tmp_path / "nope")
    assert result.returncode == 1
    assert b"not found" in result.stderr

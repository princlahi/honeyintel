"""Command line interface (typer CliRunner, no network)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from honeyintel import __version__
from honeyintel.cli import _dashboard_command, _dashboard_env, _parse_when, _range, app
from honeyintel.config import AppConfig
from tests.conftest import HONEYTOKEN, build_dataset, write_jsonl

runner = CliRunner()


@pytest.fixture
def workdir(tmp_path: Path) -> tuple[Path, Path]:
    """Config file + data dir with the fixture dataset in the log directory."""
    data = tmp_path / "data"
    cfg = tmp_path / "honeyintel.yaml"
    cfg.write_text(
        f"data_dir: {data.as_posix()}\n"
        "engine:\n  ml:\n    min_samples: 10\n    min_cluster_size: 3\n"
        f"sensors:\n  http:\n    honeytoken_password: {HONEYTOKEN}\n",
        encoding="utf-8",
    )
    events, _ = build_dataset()
    write_jsonl(data / "logs" / "events.jsonl", events)
    return cfg, data


def run(cfg: Path, *args: str) -> object:
    result = runner.invoke(app, ["--config", str(cfg), *args])
    assert result.exit_code == 0, result.output
    return result


def test_version_and_config_show(workdir: tuple[Path, Path]) -> None:
    cfg, data = workdir
    assert runner.invoke(app, ["version"]).output.strip() == __version__
    shown = run(cfg, "config", "show").output  # type: ignore[attr-defined]
    assert data.as_posix() in shown and "honeytoken_password" in shown


def test_bad_config_exits_2(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("nope: 1\n", encoding="utf-8")
    result = runner.invoke(app, ["--config", str(bad), "version"])
    assert result.exit_code == 2 and "unknown key" in result.output


def test_full_workflow(workdir: tuple[Path, Path], tmp_path: Path) -> None:
    cfg, _data = workdir
    out = run(cfg, "ingest").output  # type: ignore[attr-defined]
    assert "inserted=" in out and "malformed=0" in out
    det = run(cfg, "--log-level", "WARNING", "detect").output  # type: ignore[attr-defined]
    assert "findings=" in det and "by severity" in det
    rep = run(cfg, "report", "--format", "both", "--out", str(tmp_path / "reports")).output  # type: ignore[attr-defined]
    assert rep.count("threat-report-") == 2
    anon = run(cfg, "report", "--days", "3650", "--format", "md", "--anonymize", "--out", str(tmp_path / "anon")).output  # type: ignore[attr-defined]
    assert "-anon.md" in anon
    csv_out = tmp_path / "iocs.csv"
    run(cfg, "iocs", "--format", "csv", "--out", str(csv_out))
    assert csv_out.read_text(encoding="utf-8").startswith("kind,value")
    stix = run(cfg, "iocs", "--format", "stix", "--anonymize").output  # type: ignore[attr-defined]
    bundle = json.loads(stix)
    assert bundle["type"] == "bundle"
    assert not any(o.get("pattern", "").startswith("[user-account") for o in bundle["objects"])
    with_creds = json.loads(run(cfg, "iocs", "--format", "stix", "--include-credentials").output)  # type: ignore[attr-defined]
    assert any(o.get("pattern", "").startswith("[user-account") for o in with_creds["objects"])
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"ips": build_dataset()[1]}), encoding="utf-8")
    ev = run(cfg, "evaluate", "--labels", str(labels), "--out", str(tmp_path / "eval")).output  # type: ignore[attr-defined]
    assert "| bruteforce |" in ev
    assert json.loads((tmp_path / "eval" / "evaluation.json").read_text())["categories"]
    once = run(cfg, "pipeline", "--once", "--report-days", "0").output  # type: ignore[attr-defined]
    assert json.loads(once.strip().splitlines()[-1])["ingested"] == 0


def test_detect_with_range_and_no_ml(workdir: tuple[Path, Path]) -> None:
    cfg, _ = workdir
    run(cfg, "ingest")
    out = run(cfg, "detect", "--no-ml", "--since", "2026-10-01T08:00:00", "--until", "2026-10-02").output  # type: ignore[attr-defined]
    assert "ML disabled" in out


def test_errors_are_reported(workdir: tuple[Path, Path], tmp_path: Path) -> None:
    cfg, _ = workdir
    no_db = runner.invoke(app, ["--config", str(cfg), "report"])
    assert no_db.exit_code == 1 and "database not found" in no_db.output
    missing = runner.invoke(app, ["--config", str(cfg), "ingest", "--source", str(tmp_path / "none")])
    assert missing.exit_code == 1 and "not found" in missing.output
    run(cfg, "ingest")
    assert runner.invoke(app, ["--config", str(cfg), "report", "--format", "pdf"]).exit_code != 0
    assert runner.invoke(app, ["--config", str(cfg), "iocs", "--format", "xml"]).exit_code != 0
    bad_labels = tmp_path / "bad.json"
    bad_labels.write_text("{}", encoding="utf-8")
    run(cfg, "detect", "--no-ml")
    res = runner.invoke(app, ["--config", str(cfg), "evaluate", "--labels", str(bad_labels)])
    assert res.exit_code == 2 and "invalid labels" in res.output
    assert runner.invoke(app, ["--config", str(cfg), "detect", "--since", "yesterday"]).exit_code != 0


def test_sensors_health(workdir: tuple[Path, Path]) -> None:
    cfg, data = workdir
    unhealthy = runner.invoke(app, ["--config", str(cfg), "sensors", "health"])
    assert unhealthy.exit_code == 1 and "unhealthy" in unhealthy.output
    (data / "state").mkdir(parents=True)
    (data / "state" / "heartbeat").write_text("1")
    assert run(cfg, "sensors", "health").output.strip() == "healthy"  # type: ignore[attr-defined]


def test_dashboard_command_is_localhost(monkeypatch: pytest.MonkeyPatch, workdir: tuple[Path, Path]) -> None:
    cfg, _ = workdir
    seen: dict[str, object] = {}

    def fake_run(cmd: list[str], env: dict[str, str], cwd: Path, check: bool) -> subprocess.CompletedProcess[bytes]:
        seen["cmd"], seen["env"] = cmd, env
        seen["theme"] = (cwd / ".streamlit" / "config.toml").read_text(encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr("honeyintel.cli.subprocess.run", fake_run)
    out = run(cfg, "dashboard", "--port", "8600").output  # type: ignore[attr-defined]
    assert "http://127.0.0.1:8600" in out
    cmd = seen["cmd"]
    assert cmd[cmd.index("--server.address") + 1] == "127.0.0.1"  # type: ignore[union-attr]
    assert seen["env"]["HONEYINTEL_CONFIG"] == str(cfg.resolve())  # type: ignore[index]
    assert 'base = "light"' in seen["theme"] and 'toolbarMode = "minimal"' in seen["theme"]  # type: ignore[operator]
    base = AppConfig()
    assert "--browser.gatherUsageStats" in _dashboard_command(base, None)
    assert _dashboard_env(base, None)["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] == "false"


def test_time_parsing() -> None:
    assert _parse_when(None) is None
    assert _parse_when("2026-10-01T10:00:00+02:00").hour == 8  # type: ignore[union-attr]
    start, end = _range(None, "2026-10-10", 3)
    assert (end - start).days == 3  # type: ignore[operator]

"""Command line interface.

Commands::

    honeyintel sensors start      run the honeypot sensors
    honeyintel sensors health     exit 0 if the sensors wrote a recent heartbeat
    honeyintel ingest             load JSONL logs into SQLite
    honeyintel detect             sessions + enrichment + rules + ML + indicators
    honeyintel report             HTML / Markdown threat report
    honeyintel iocs               export indicators (CSV / STIX 2.1)
    honeyintel evaluate           score detections against a labels file
    honeyintel pipeline           ingest + detect (+ report) once or in a loop
    honeyintel dashboard          launch the Streamlit dashboard (localhost)
    honeyintel demo               local live demo: sensors on 127.0.0.1 + pipeline + dashboard
    honeyintel config show        print the effective configuration

Heavy dependencies (pandas, sklearn, asyncssh, streamlit) are imported inside
commands, so the sensor image only needs ``honeyintel[sensors]``.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from honeyintel import __version__
from honeyintel.config import AppConfig, ConfigError, dump_config, load_config
from honeyintel.logutil import get_logger, setup_logging

if TYPE_CHECKING:
    from sqlalchemy.engine import Engine

app = typer.Typer(help="Honeypot Threat Intelligence Platform", no_args_is_help=True, add_completion=False)
sensors_app = typer.Typer(help="Run and check the honeypot sensors.", no_args_is_help=True)
config_app = typer.Typer(help="Inspect configuration.", no_args_is_help=True)
app.add_typer(sensors_app, name="sensors")
app.add_typer(config_app, name="config")

log = get_logger("cli")


@dataclass
class State:
    cfg: AppConfig
    config_path: str | None = None


def _state(ctx: typer.Context) -> State:
    return ctx.ensure_object(State)  # type: ignore[no-any-return]


@app.callback()
def main_callback(
    ctx: typer.Context,
    config: Path | None = typer.Option(None, "--config", "-c", help="YAML configuration file."),
    data_dir: str | None = typer.Option(None, "--data-dir", "-d", help="Override data_dir."),
    log_level: str | None = typer.Option(None, "--log-level", help="DEBUG, INFO, WARNING, ERROR."),
) -> None:
    """Load configuration and set up logging for every command."""
    try:
        cfg = load_config(config, data_dir)
    except ConfigError as exc:
        typer.secho(f"configuration error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc
    if log_level:
        cfg.log_level = log_level.upper()
    setup_logging(cfg.log_level, cfg.log_format)
    ctx.obj = State(cfg, str(config) if config else os.environ.get("HONEYINTEL_CONFIG"))


def _engine(cfg: AppConfig, readonly: bool = False) -> Engine:
    from honeyintel.engine.db import init_db, make_engine

    if readonly and not cfg.db_path.exists():
        typer.secho(f"database not found: {cfg.db_path} (run `honeyintel ingest` first)", fg=typer.colors.RED, err=True)
        raise typer.Exit(1)
    engine = make_engine(cfg.db_path, readonly=readonly)
    if not readonly:
        init_db(engine)
    return engine


def _parse_when(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise typer.BadParameter(
            f"invalid date/time {value!r}; use ISO format, e.g. 2026-10-01 or 2026-10-01T12:00"
        ) from exc
    if ts.tzinfo is not None:
        ts = ts.astimezone(UTC).replace(tzinfo=None)
    return ts


def _range(since: str | None, until: str | None, days: int | None) -> tuple[datetime | None, datetime | None]:
    start, end = _parse_when(since), _parse_when(until)
    if days is not None:
        end = end or datetime.now(UTC).replace(tzinfo=None)
        start = end - timedelta(days=days)
    return start, end


# --------------------------------------------------------------------------- sensors


@sensors_app.command("start")
def sensors_start(
    ctx: typer.Context,
    only: str | None = typer.Option(None, help="Comma-separated subset: ssh,http,telnet."),
) -> None:
    """Run the honeypot sensors until interrupted."""
    from honeyintel.sensors.runner import run_sensors

    cfg = _state(ctx).cfg
    wanted = {s.strip() for s in only.split(",")} if only else None
    try:
        asyncio.run(run_sensors(cfg, wanted))
    except KeyboardInterrupt:
        typer.echo("stopped")
    except (OSError, RuntimeError) as exc:
        typer.secho(f"sensor error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc


@sensors_app.command("health")
def sensors_health(
    ctx: typer.Context, max_age: float = typer.Option(90.0, help="Max heartbeat age in seconds.")
) -> None:
    """Exit 0 if the sensors are alive (used as the Docker healthcheck)."""
    from honeyintel.sensors.runner import check_health

    healthy = check_health(_state(ctx).cfg, max_age)
    typer.echo("healthy" if healthy else "unhealthy")
    raise typer.Exit(0 if healthy else 1)


# --------------------------------------------------------------------------- engine


@app.command()
def ingest(
    ctx: typer.Context,
    source: Path | None = typer.Option(
        None, "--source", "-s", help="Log file or directory (default: configured log dir)."
    ),
) -> None:
    """Ingest JSON Lines logs (native or Cowrie) into the database."""
    from honeyintel.engine.ingest import ingest_logs

    cfg = _state(ctx).cfg
    try:
        stats = ingest_logs(_engine(cfg), cfg, source)
    except FileNotFoundError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    typer.echo(
        f"files={stats.files} skipped={stats.files_skipped} lines={stats.lines} inserted={stats.inserted} "
        f"duplicates={stats.duplicates} malformed={stats.malformed} ({stats.elapsed_s}s)"
    )


@app.command()
def detect(
    ctx: typer.Context,
    since: str | None = typer.Option(None, help="Only analyse events at/after this ISO time."),
    until: str | None = typer.Option(None, help="Only analyse events at/before this ISO time."),
    no_ml: bool = typer.Option(False, "--no-ml", help="Skip anomaly detection and clustering."),
) -> None:
    """Run sessionisation, enrichment, rules and ML; store findings, campaigns and indicators."""
    from honeyintel.engine.detect import run_detection

    cfg = _state(ctx).cfg
    s = run_detection(_engine(cfg), cfg, _parse_when(since), _parse_when(until), use_ml=not no_ml)
    typer.echo(
        f"events={s.n_events} ips={s.n_ips} findings={s.n_findings} campaigns={s.n_clusters} "
        f"anomalies={s.n_anomalies} indicators={s.n_indicators} ({s.elapsed_s}s)"
    )
    if s.by_severity:
        typer.echo("by severity: " + ", ".join(f"{k}={v}" for k, v in sorted(s.by_severity.items())))
    if s.ml_note:
        typer.echo(f"note: {s.ml_note}")
    for err in s.rule_errors:
        typer.secho(f"rule error: {err}", fg=typer.colors.YELLOW, err=True)


@app.command()
def report(
    ctx: typer.Context,
    since: str | None = typer.Option(None, help="Start of the period (ISO)."),
    until: str | None = typer.Option(None, help="End of the period (ISO)."),
    days: int | None = typer.Option(None, help="Last N days (overrides --since)."),
    fmt: str = typer.Option("both", "--format", "-f", help="html, md or both."),
    anonymize: bool | None = typer.Option(None, "--anonymize/--no-anonymize", help="Mask IPs and passwords."),
    out: Path | None = typer.Option(None, help="Output directory."),
) -> None:
    """Generate a self-contained HTML and/or Markdown threat report."""
    from honeyintel.reporting.report import generate_report

    cfg = _state(ctx).cfg
    formats = ("html", "md") if fmt == "both" else (fmt,)
    if any(f not in ("html", "md") for f in formats):
        raise typer.BadParameter("--format must be html, md or both")
    start, end = _range(since, until, days)
    for path in generate_report(_engine(cfg, readonly=True), cfg, start, end, formats, anonymize, out):
        typer.echo(str(path))


@app.command()
def iocs(
    ctx: typer.Context,
    fmt: str = typer.Option("csv", "--format", "-f", help="csv or stix."),
    include_credentials: bool | None = typer.Option(
        None, "--include-credentials/--no-credentials", help="Default: included in CSV, excluded from STIX."
    ),
    anonymize: bool = typer.Option(False, "--anonymize", help="Mask IPs and passwords for public sharing."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Output file (default: stdout)."),
) -> None:
    """Export indicators (IPs, URLs, hashes, HASSH, credentials) as CSV or STIX 2.1."""
    from honeyintel.engine.indicators import Indicator, prepare_for_export, to_csv, to_stix_bundle
    from honeyintel.reporting.anonymize import make_anonymizer
    from honeyintel.reporting.stats import indicators as load_indicators

    cfg = _state(ctx).cfg
    if fmt not in ("csv", "stix"):
        raise typer.BadParameter("--format must be csv or stix")
    rows = load_indicators(_engine(cfg, readonly=True))
    items = [Indicator.from_row(r) for r in rows.to_dict(orient="records")]
    creds = include_credentials if include_credentials is not None else fmt == "csv"
    anon = make_anonymizer(cfg.reporting.anonymize_mode, cfg.reporting.anonymize_salt) if anonymize else None
    items = prepare_for_export(items, creds, anon)
    text = to_csv(items) if fmt == "csv" else json.dumps(to_stix_bundle(items, cfg.reporting.organization), indent=2)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
        typer.echo(f"wrote {len(items)} indicators to {out}")
    else:
        typer.echo(text)


@app.command()
def evaluate(
    ctx: typer.Context,
    labels: Path = typer.Option(
        ..., "--labels", "-l", exists=True, dir_okay=False, help="Ground-truth labels (JSON or CSV)."
    ),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write evaluation.md and evaluation.json here."),
) -> None:
    """Report precision, recall and false-positive rate per detection category."""
    from honeyintel.evaluate import REAL_WORLD_NOTE, run_evaluation, to_markdown

    cfg = _state(ctx).cfg
    try:
        metrics, n_ips = run_evaluation(_engine(cfg, readonly=True), labels)
    except (ValueError, json.JSONDecodeError) as exc:
        typer.secho(f"invalid labels file: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc
    md = to_markdown(metrics, n_ips)
    typer.echo(md)
    if out:
        out.mkdir(parents=True, exist_ok=True)
        (out / "evaluation.md").write_text(md, encoding="utf-8", newline="\n")
        doc = {"ips": n_ips, "note": REAL_WORLD_NOTE, "categories": [m.as_dict() for m in metrics]}
        (out / "evaluation.json").write_text(json.dumps(doc, indent=2), encoding="utf-8", newline="\n")


@app.command()
def pipeline(
    ctx: typer.Context,
    interval: float = typer.Option(600.0, help="Seconds between cycles."),
    once: bool = typer.Option(False, "--once", help="Run a single cycle and exit."),
    report_days: int = typer.Option(7, help="Report window in days (0 disables reports)."),
) -> None:
    """Ingest + detect (+ report) once or continuously (engine container entrypoint)."""
    from honeyintel.engine.pipeline import run_forever, run_once

    cfg = _state(ctx).cfg
    if once:
        typer.echo(json.dumps(run_once(cfg, report_days or None), default=str))
        return
    try:
        run_forever(cfg, interval, report_days=report_days or None)
    except KeyboardInterrupt:
        typer.echo("stopped")


def _dashboard_command(cfg: AppConfig, port: int | None) -> list[str]:
    app_path = Path(__file__).parent / "dashboard" / "app.py"
    return [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path),
        "--server.address",
        cfg.dashboard.bind,
        "--server.port",
        str(port or cfg.dashboard.port),
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
        "--global.developmentMode",
        "false",
    ]


def _dashboard_env(cfg: AppConfig, config_path: str | None) -> dict[str, str]:
    env = dict(os.environ)
    env["HONEYINTEL_DATA_DIR"] = str(Path(cfg.data_dir).resolve())
    if config_path:
        env["HONEYINTEL_CONFIG"] = str(Path(config_path).resolve())
    env["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] = "false"
    return env


def _dashboard_workdir(cfg: AppConfig) -> Path:
    """Private working dir holding the generated ``.streamlit/config.toml`` (theme, toolbar, telemetry off).

    Streamlit reads project config from ``$CWD/.streamlit``; generating it from the
    design tokens keeps the theme identical however the dashboard is launched.
    """
    from honeyintel.dashboard.theme import palette, streamlit_config_toml

    work = Path(tempfile.mkdtemp(prefix="honeyintel-dashboard-"))
    (work / ".streamlit").mkdir()
    (work / ".streamlit" / "config.toml").write_text(
        streamlit_config_toml(palette(cfg.dashboard.theme)), encoding="utf-8", newline="\n"
    )
    return work


@app.command()
def dashboard(
    ctx: typer.Context,
    port: int | None = typer.Option(None, help="Port (default from config)."),
) -> None:
    """Launch the Streamlit dashboard bound to localhost (reach it through an SSH tunnel)."""
    state = _state(ctx)
    cfg = state.cfg
    in_container = Path("/.dockerenv").exists()  # compose publishes it on 127.0.0.1 only
    if cfg.dashboard.bind not in ("127.0.0.1", "localhost", "::1") and not in_container:
        typer.secho(
            f"warning: dashboard bound to {cfg.dashboard.bind}; it is meant for localhost only", fg=typer.colors.YELLOW
        )
    cfg_path = state.config_path
    typer.echo(f"dashboard: http://{cfg.dashboard.bind}:{port or cfg.dashboard.port}")
    work = _dashboard_workdir(cfg)
    try:
        subprocess.run(_dashboard_command(cfg, port), env=_dashboard_env(cfg, cfg_path), cwd=work, check=False)  # noqa: S603
    except KeyboardInterrupt:
        typer.echo("stopped")
    finally:
        shutil.rmtree(work, ignore_errors=True)


@app.command()
def demo(
    ctx: typer.Context,
    data_dir: Path = typer.Option(Path("data/demo"), help="Where the demo keeps logs, database and reports."),
    interval: float = typer.Option(30.0, help="Seconds between analysis cycles."),
    with_dashboard: bool = typer.Option(True, "--dashboard/--no-dashboard", help="Also launch the dashboard."),
) -> None:
    """Local live demo: sensors on 127.0.0.1, analysis every few seconds, dashboard on localhost.

    Nothing is exposed beyond this machine. Interact with the sensors yourself
    (an SSH client, curl, telnet) and watch events, findings and reports appear.
    """
    from honeyintel.engine.pipeline import run_forever
    from honeyintel.sensors.runner import run_sensors

    cfg = _state(ctx).cfg
    cfg.data_dir = str(data_dir)
    for svc in (cfg.sensors.ssh, cfg.sensors.http, cfg.sensors.telnet):
        svc.bind = "127.0.0.1"
    cfg.sensors.ssh.login_success_rate = max(cfg.sensors.ssh.login_success_rate, 0.3)
    cfg.sensors.ssh.min_failed_before_success = 1
    cfg.sensors.telnet.login_success_rate = max(cfg.sensors.telnet.login_success_rate, 0.3)
    cfg.engine.ml.min_samples = min(cfg.engine.ml.min_samples, 5)
    cfg.engine.ml.min_cluster_size = min(cfg.engine.ml.min_cluster_size, 2)
    data_dir.mkdir(parents=True, exist_ok=True)

    stop = threading.Event()
    worker = threading.Thread(target=run_forever, args=(cfg, interval, stop, 7), daemon=True)
    worker.start()
    dash: subprocess.Popen[bytes] | None = None
    work: Path | None = None
    if with_dashboard:
        demo_cfg = data_dir / "demo-config.yaml"
        demo_cfg.write_text(dump_config(cfg), encoding="utf-8")
        work = _dashboard_workdir(cfg)
        dash = subprocess.Popen(_dashboard_command(cfg, None), env=_dashboard_env(cfg, str(demo_cfg)), cwd=work)  # noqa: S603
    s = cfg.sensors
    typer.secho("honeyintel local demo - everything is bound to 127.0.0.1", bold=True)
    typer.echo(f"  SSH     ssh -p {s.ssh.port} root@127.0.0.1        (any password; ~30% of logins succeed)")
    typer.echo(f"  HTTP    http://127.0.0.1:{s.http.port}/  /login  /wp-login.php  /.env")
    typer.echo(f"  Telnet  telnet 127.0.0.1 {s.telnet.port}")
    if with_dashboard:
        typer.echo(
            f"  Dashboard http://{cfg.dashboard.bind}:{cfg.dashboard.port}  (analysis refreshes every {interval:.0f}s)"
        )
    typer.echo(f"  Data    {data_dir.resolve()}   - press Ctrl+C to stop")
    try:
        asyncio.run(run_sensors(cfg))
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        if dash is not None:
            dash.terminate()
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
        typer.echo("demo stopped")


@config_app.command("show")
def config_show(ctx: typer.Context) -> None:
    """Print the effective configuration as YAML."""
    typer.echo(dump_config(_state(ctx).cfg))


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


def main() -> None:
    """Console-script entry point."""
    app(obj=None)


if __name__ == "__main__":  # pragma: no cover
    main()

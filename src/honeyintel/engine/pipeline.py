"""Continuous analysis loop used by the engine container: ingest -> detect -> report."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from threading import Event

from sqlalchemy import func, select

from honeyintel.config import AppConfig
from honeyintel.engine.db import DetectionRunRow, init_db, make_engine
from honeyintel.engine.detect import run_detection
from honeyintel.engine.ingest import ingest_logs
from honeyintel.logutil import get_logger

log = get_logger(__name__)


def run_once(cfg: AppConfig, report_days: int | None = 7) -> dict[str, object]:
    """One full cycle. Returns a small status dictionary."""
    engine = make_engine(cfg.db_path)
    init_db(engine)
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    stats = ingest_logs(engine, cfg)
    status: dict[str, object] = {"ingested": stats.inserted, "malformed": stats.malformed}
    with engine.connect() as conn:
        previous_runs = conn.execute(select(func.count()).select_from(DetectionRunRow)).scalar_one()
    if stats.inserted or previous_runs == 0:
        summary = run_detection(engine, cfg)
        status.update(findings=summary.n_findings, clusters=summary.n_clusters)
        if report_days:
            from honeyintel.reporting.report import generate_report

            end = datetime.now(UTC).replace(tzinfo=None)
            paths = generate_report(engine, cfg, end - timedelta(days=report_days), end, formats=("html", "md"))
            status["reports"] = [str(p) for p in paths]
    else:
        status["detection"] = "skipped (no new events)"
    engine.dispose()
    return status


def run_forever(cfg: AppConfig, interval_s: float, stop: Event | None = None, report_days: int | None = 7) -> None:
    """Run :func:`run_once` every ``interval_s`` seconds until ``stop`` is set."""
    stop = stop or Event()
    while not stop.is_set():
        started = time.monotonic()
        try:
            log.info("pipeline cycle finished", extra=run_once(cfg, report_days))
        except Exception:
            log.exception("pipeline cycle failed; will retry next interval")
        stop.wait(max(1.0, interval_s - (time.monotonic() - started)))

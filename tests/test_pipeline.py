"""The engine container's loop: ingest -> detect -> report, once or forever."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from honeyintel.config import AppConfig
from honeyintel.engine.pipeline import run_forever, run_once
from tests.conftest import write_jsonl


def test_run_once_full_cycle_then_skips(cfg: AppConfig, dataset) -> None:  # type: ignore[no-untyped-def]
    events, _ = dataset
    write_jsonl(cfg.log_dir / "events.jsonl", events)
    status = run_once(cfg, report_days=3650)
    assert status["ingested"] == len(events)
    assert status["findings"] > 0
    reports = [Path(p) for p in status["reports"]]  # type: ignore[union-attr]
    assert sorted(p.suffix for p in reports) == [".html", ".md"]
    assert all(p.exists() for p in reports)
    again = run_once(cfg, report_days=None)
    assert again == {"ingested": 0, "malformed": 0, "detection": "skipped (no new events)"}


def test_first_cycle_runs_detection_even_without_events(cfg: AppConfig) -> None:
    first = run_once(cfg, report_days=None)
    assert first["findings"] == 0 and "detection" not in first
    assert run_once(cfg, report_days=None)["detection"] == "skipped (no new events)"


def test_run_forever_survives_errors_and_stops(cfg: AppConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []
    stop = threading.Event()

    def fake_once(c: AppConfig, days: int | None) -> dict[str, object]:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("transient failure")
        stop.set()
        return {"ok": True}

    monkeypatch.setattr("honeyintel.engine.pipeline.run_once", fake_once)
    run_forever(cfg, interval_s=0.01, stop=stop)
    assert len(calls) == 2  # the failed cycle was logged, the loop carried on

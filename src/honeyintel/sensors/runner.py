"""Start, supervise and stop the enabled sensors."""

from __future__ import annotations

import asyncio
import contextlib
import signal
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from honeyintel.config import AppConfig
from honeyintel.logutil import get_logger
from honeyintel.sensors.eventlog import EventLog
from honeyintel.sensors.payloads import PayloadStore

log = get_logger(__name__)

HEARTBEAT_FILE = "heartbeat"
HEARTBEAT_INTERVAL_S = 15.0


class Sensor(Protocol):
    name: str
    bound_port: int | None

    async def start(self) -> None: ...

    async def stop(self) -> None: ...


def build_sensors(
    cfg: AppConfig, events: EventLog, payloads: PayloadStore, only: set[str] | None = None
) -> list[Sensor]:
    """Instantiate the enabled sensors (optionally restricted to ``only``)."""
    wanted = {s.lower() for s in only} if only else {"ssh", "http", "telnet"}
    sensors: list[Sensor] = []
    if cfg.sensors.ssh.enabled and "ssh" in wanted:
        from honeyintel.sensors.ssh import SSHSensor  # asyncssh is only needed for SSH

        sensors.append(SSHSensor(cfg, events, payloads))
    if cfg.sensors.http.enabled and "http" in wanted:
        from honeyintel.sensors.web import HTTPSensor

        sensors.append(HTTPSensor(cfg, events, payloads))
    if cfg.sensors.telnet.enabled and "telnet" in wanted:
        from honeyintel.sensors.telnet import TelnetSensor

        sensors.append(TelnetSensor(cfg, events, payloads))
    return sensors


def heartbeat_path(cfg: AppConfig) -> Path:
    return cfg.resolve(cfg.sensors.state_dir) / HEARTBEAT_FILE


def check_health(cfg: AppConfig, max_age_s: float = 90.0) -> bool:
    """True if the sensor process wrote a heartbeat recently (Docker healthcheck)."""
    try:
        age = time.time() - heartbeat_path(cfg).stat().st_mtime
    except OSError:
        return False
    return age <= max_age_s


async def _heartbeat(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    while True:
        with contextlib.suppress(OSError):
            path.write_text(str(int(time.time())), encoding="ascii")
        await asyncio.sleep(HEARTBEAT_INTERVAL_S)


async def run_sensors(
    cfg: AppConfig,
    only: set[str] | None = None,
    stop_event: asyncio.Event | None = None,
    on_ready: Callable[[list[Sensor]], None] | None = None,
) -> None:
    """Run the sensors until ``stop_event`` is set or SIGINT/SIGTERM is received."""
    events = EventLog(cfg.log_dir, cfg.sensors.rotate_max_bytes, cfg.sensors.rotate_keep)
    payloads = PayloadStore(
        cfg.resolve(cfg.sensors.payload_dir),
        cfg.sensors.payload_max_bytes,
        cfg.sensors.payload_total_max_bytes,
        enabled=cfg.sensors.capture_payloads,
    )
    sensors = build_sensors(cfg, events, payloads, only)
    if not sensors:
        raise RuntimeError("no sensors enabled")
    stop = stop_event or asyncio.Event()
    loop = asyncio.get_running_loop()
    if sys.platform != "win32":
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.add_signal_handler(sig, stop.set)
    started: list[Sensor] = []
    beat = asyncio.create_task(_heartbeat(heartbeat_path(cfg)))
    try:
        for sensor in sensors:
            await sensor.start()
            started.append(sensor)
        log.info(
            "sensors running",
            extra={"sensors": [f"{s.name}:{s.bound_port}" for s in started], "log_dir": str(cfg.log_dir)},
        )
        if on_ready is not None:
            on_ready(started)
        await stop.wait()
    finally:
        beat.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await beat
        for sensor in reversed(started):
            with contextlib.suppress(Exception):
                await sensor.stop()
        events.close()
        log.info("sensors stopped", extra={"events_written": events.written, "events_dropped": events.dropped})

"""Append-only JSON Lines event log with size-based rotation.

* Lines are pure ASCII (``ensure_ascii=True``): attacker-controlled control
  characters and escape sequences are JSON-escaped, so ``cat``-ing a log file
  can never inject terminal escape codes.
* The active file is ``events.jsonl``; when it would exceed ``max_bytes`` it is
  renamed to ``events-<UTC timestamp>.jsonl`` and only ``keep`` rotated files
  are retained, bounding total disk usage to ``(keep + 1) * max_bytes``.
* Writes are serialised with a lock so the log can be shared by all sensors.
* I/O errors are logged and the event is dropped: a full disk must never crash
  the honeypot.
"""

from __future__ import annotations

import contextlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from honeyintel.logutil import get_logger

log = get_logger(__name__)

ACTIVE_NAME = "events.jsonl"


class EventLog:
    """Thread-safe JSONL writer."""

    def __init__(self, directory: Path, max_bytes: int = 100 * 1024 * 1024, keep: int = 20) -> None:
        self.directory = Path(directory)
        self.max_bytes = max(1024, int(max_bytes))
        self.keep = max(0, int(keep))
        self._lock = threading.Lock()
        self._fh: IO[bytes] | None = None
        self._size = 0
        self.written = 0
        self.dropped = 0
        self.directory.mkdir(parents=True, exist_ok=True)

    @property
    def path(self) -> Path:
        """Path of the active log file."""
        return self.directory / ACTIVE_NAME

    def _open(self) -> IO[bytes]:
        if self._fh is None:
            self._fh = open(self.path, "ab")  # noqa: SIM115 - long-lived handle
            self._size = self._fh.tell()
        return self._fh

    def _rotate(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
        target = self.directory / f"events-{stamp}.jsonl"
        if self.path.exists():
            self.path.replace(target)
        rotated = sorted(self.directory.glob("events-*.jsonl"))
        for old in rotated[: max(0, len(rotated) - self.keep)]:
            try:
                old.unlink()
            except OSError as exc:  # pragma: no cover - best effort cleanup
                log.warning("could not delete rotated log", extra={"file": str(old), "error": str(exc)})

    def write(self, event: dict[str, Any]) -> bool:
        """Append one event. Returns ``False`` if the event had to be dropped."""
        try:
            line = (json.dumps(event, ensure_ascii=True, separators=(",", ":"), default=str) + "\n").encode("ascii")
        except (TypeError, ValueError) as exc:
            self.dropped += 1
            log.error("unserialisable event dropped", extra={"error": str(exc)})
            return False
        with self._lock:
            try:
                fh = self._open()
                if self._size and self._size + len(line) > self.max_bytes:
                    self._rotate()
                    fh = self._open()
                fh.write(line)
                fh.flush()
                self._size += len(line)
                self.written += 1
                return True
            except OSError as exc:
                self.dropped += 1
                log.error("event log write failed", extra={"error": str(exc)})
                if self._fh is not None:
                    with contextlib.suppress(OSError):
                        self._fh.close()
                    self._fh = None
                return False

    def close(self) -> None:
        """Flush and close the active file."""
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None

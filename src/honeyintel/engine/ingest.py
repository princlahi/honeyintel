"""Streaming, batched, idempotent ingestion of JSON Lines logs into SQLite.

* Files are streamed line by line in binary mode (constant memory, any size)
  and rows are inserted in batches inside short transactions.
* Inserts use ``INSERT ... ON CONFLICT(event_id) DO NOTHING``, so re-ingesting
  a file never duplicates events.
* Per-file offsets are stored in ``ingest_state``; the next run resumes where
  the last one stopped. A changed first line (rotation / truncation) resets
  the offset. A trailing partial line (file still being written) is left for
  the next run.
* Malformed lines (bad JSON, schema violations, oversized lines) are counted,
  logged at a throttled rate and copied to a quarantine file for inspection.
* ``.gz`` archives (e.g. compressed by logrotate) are ingested once.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from honeyintel.config import AppConfig
from honeyintel.engine.db import EventRow, IngestStateRow, init_db, with_retry
from honeyintel.engine.normalize import NormalizationError, normalize_record
from honeyintel.logutil import get_logger

log = get_logger(__name__)

LOG_PATTERNS = ("*.jsonl", "*.json", "*.jsonl.gz", "*.json.gz")
_MAX_WARNINGS = 20


@dataclass
class IngestStats:
    """Counters for one ingest run."""

    files: int = 0
    files_skipped: int = 0
    lines: int = 0
    inserted: int = 0
    duplicates: int = 0
    skipped: int = 0
    malformed: int = 0
    elapsed_s: float = 0.0
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if k != "errors"} | {"errors": self.errors[:10]}


class _Quarantine:
    """Size-capped sink for malformed lines."""

    def __init__(self, directory: Path, max_bytes: int) -> None:
        self.directory = directory
        self.max_bytes = max_bytes
        self.written = 0
        self._fh: IO[str] | None = None

    def add(self, source: Path, line_no: int, error: str, raw: bytes) -> None:
        if self.written >= self.max_bytes:
            return
        if self._fh is None:
            self.directory.mkdir(parents=True, exist_ok=True)
            name = f"malformed-{datetime.now(UTC):%Y%m%d}.jsonl"
            self._fh = open(self.directory / name, "a", encoding="ascii", newline="\n")  # noqa: SIM115
        doc = {"file": str(source), "line": line_no, "error": error, "raw": raw[:2048].decode("utf-8", "replace")}
        text = json.dumps(doc, ensure_ascii=True) + "\n"
        self._fh.write(text)
        self.written += len(text)

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None


def discover_files(path: Path) -> list[Path]:
    """List log files under ``path`` (or ``path`` itself), oldest name first."""
    if path.is_file():
        return [path]
    files: set[Path] = set()
    for pattern in LOG_PATTERNS:
        files.update(p for p in path.rglob(pattern) if p.is_file())
    # rotated files (events-<ts>.jsonl) sort before the active events.jsonl
    return sorted(files, key=lambda p: (p.name == "events.jsonl", str(p)))


def _iter_lines(fh: IO[bytes], start: int, max_line: int) -> Iterator[tuple[bytes | None, int, bool]]:
    """Yield ``(line or None if oversized, end_offset, complete)``."""
    offset = start
    while True:
        chunk = fh.readline(max_line + 1)
        if not chunk:
            return
        if len(chunk) > max_line and not chunk.endswith(b"\n"):
            # oversized: skip to the end of this line without buffering it
            skipped = len(chunk)
            while True:
                more = fh.readline(65536)
                skipped += len(more)
                if not more or more.endswith(b"\n"):
                    break
            offset += skipped
            yield None, offset, bool(more)
            continue
        offset += len(chunk)
        yield chunk, offset, chunk.endswith(b"\n")


def _head_sha(path: Path) -> str | None:
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rb") as fh:
            return hashlib.sha256(fh.readline(4096)).hexdigest()
    except OSError:
        return None


class Ingestor:
    """Ingest log files into the database."""

    def __init__(self, engine: Engine, cfg: AppConfig) -> None:
        self.engine = engine
        self.cfg = cfg
        self.batch_size = cfg.engine.ingest_batch_size
        self.max_line = cfg.engine.max_line_bytes
        self.quarantine = _Quarantine(cfg.resolve(cfg.engine.quarantine_dir), cfg.engine.quarantine_max_bytes)
        init_db(engine)

    # ------------------------------------------------------------------ state

    def _get_state(self, path: Path) -> IngestStateRow | None:
        with Session(self.engine) as session:
            row = session.get(IngestStateRow, str(path.resolve()))
            if row is not None:
                session.expunge(row)
            return row

    def _save_state(self, path: Path, offset: int, head: str | None, complete: bool) -> None:
        stmt = sqlite_insert(IngestStateRow).values(
            path=str(path.resolve()),
            offset=offset,
            head_sha=head,
            complete=complete,
            updated_at=datetime.now(UTC).replace(tzinfo=None),
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=["path"],
            set_={"offset": offset, "head_sha": head, "complete": complete, "updated_at": stmt.excluded.updated_at},
        )

        def run() -> None:
            with self.engine.begin() as conn:
                conn.execute(stmt)

        with_retry(run, self.cfg.engine.lock_retries, self.cfg.engine.lock_base_delay_s)

    # ------------------------------------------------------------------ writing

    def _flush(self, batch: list[dict[str, Any]], stats: IngestStats) -> None:
        if not batch:
            return
        stmt = sqlite_insert(EventRow).on_conflict_do_nothing(index_elements=["event_id"])

        def run() -> int:
            with self.engine.begin() as conn:
                result = conn.execute(stmt, batch)
                return int(result.rowcount if result.rowcount is not None and result.rowcount >= 0 else len(batch))

        inserted = with_retry(run, self.cfg.engine.lock_retries, self.cfg.engine.lock_base_delay_s)
        stats.inserted += inserted
        stats.duplicates += len(batch) - inserted
        batch.clear()

    # ------------------------------------------------------------------ reading

    def _bad_line(self, stats: IngestStats, path: Path, line_no: int, error: str, raw: bytes) -> None:
        stats.malformed += 1
        if stats.malformed <= _MAX_WARNINGS:
            log.warning("malformed log line", extra={"file": path.name, "line": line_no, "error": error})
            if len(stats.errors) < 50:
                stats.errors.append(f"{path.name}:{line_no}: {error}")
        self.quarantine.add(path, line_no, error, raw)

    def ingest_file(self, path: Path, stats: IngestStats) -> None:
        """Ingest one file incrementally."""
        gz = path.suffix == ".gz"
        head = _head_sha(path)
        state = self._get_state(path)
        start = 0
        if state is not None and state.head_sha == head:
            if gz and state.complete:
                stats.files_skipped += 1
                return
            if not gz:
                size = path.stat().st_size
                start = state.offset if state.offset <= size else 0
                if start == size:
                    stats.files_skipped += 1
                    return
        stats.files += 1
        batch: list[dict[str, Any]] = []
        offset = start
        line_no = 0
        opener = gzip.open if gz else open
        with opener(path, "rb") as fh:
            if start:
                fh.seek(start)
            for raw, end, complete in _iter_lines(fh, start, self.max_line):
                line_no += 1
                if raw is None:
                    self._bad_line(stats, path, line_no, "line exceeds max_line_bytes", b"")
                    offset = end
                    continue
                if not complete and not gz:
                    break  # partial trailing line: still being written
                offset = end
                stats.lines += 1
                text = raw.strip()
                if not text:
                    continue
                try:
                    row = normalize_record(json.loads(text))
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    self._bad_line(
                        stats, path, line_no, f"invalid JSON: {exc.msg if hasattr(exc, 'msg') else exc}", raw
                    )
                    continue
                except NormalizationError as exc:
                    self._bad_line(stats, path, line_no, str(exc), raw)
                    continue
                if row is None:
                    stats.skipped += 1
                    continue
                batch.append(row)
                if len(batch) >= self.batch_size:
                    self._flush(batch, stats)
                    if not gz:
                        self._save_state(path, offset, head, False)
        self._flush(batch, stats)
        self._save_state(path, offset, head, gz)

    def ingest(self, source: Path) -> IngestStats:
        """Ingest a file or every log file under a directory."""
        stats = IngestStats()
        started = time.monotonic()
        if not source.exists():
            raise FileNotFoundError(f"log source not found: {source}")
        try:
            for path in discover_files(source):
                try:
                    self.ingest_file(path, stats)
                except OSError as exc:
                    stats.errors.append(f"{path.name}: {exc}")
                    log.error("cannot read log file", extra={"file": str(path), "error": str(exc)})
        finally:
            self.quarantine.close()
        stats.elapsed_s = round(time.monotonic() - started, 3)
        log.info("ingest finished", extra=stats.as_dict())
        return stats


def ingest_logs(engine: Engine, cfg: AppConfig, source: Path | None = None) -> IngestStats:
    """Convenience wrapper: ingest ``source`` (default: configured log dir)."""
    return Ingestor(engine, cfg).ingest(source or cfg.log_dir)

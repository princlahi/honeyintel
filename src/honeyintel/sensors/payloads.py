"""Inert, hashed, size-capped payload storage.

Payloads are *data that attackers pushed at the honeypot* (for example the
bytes of an ``echo -ne '\\x7f\\x45...' > f`` dropper, or an exploit request
body). They are never fetched from the internet and never executed:

* content is gzip-compressed before it touches disk, so even an ELF binary is
  stored as an inert ``.gz`` blob that cannot be executed in place;
* files are named by the SHA-256 of the *uncompressed* content (deduplicated)
  and created read-only (mode 0400);
* each payload is capped at ``max_bytes`` and the store at ``total_max_bytes``.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import os
import threading
from dataclasses import dataclass
from pathlib import Path

from honeyintel.logutil import get_logger

log = get_logger(__name__)


@dataclass(frozen=True)
class StoredPayload:
    """Result of a capture attempt."""

    sha256: str
    size: int
    stored: bool
    truncated: bool
    filename: str | None


class PayloadStore:
    """Content-addressed store for inert payload blobs."""

    def __init__(
        self,
        directory: Path,
        max_bytes: int = 1_048_576,
        total_max_bytes: int = 256 * 1024 * 1024,
        enabled: bool = True,
    ) -> None:
        self.directory = Path(directory)
        self.max_bytes = max(1, max_bytes)
        self.total_max_bytes = max(0, total_max_bytes)
        self.enabled = enabled
        self._lock = threading.Lock()
        self._used = 0
        if enabled:
            self.directory.mkdir(parents=True, exist_ok=True)
            self._used = sum(p.stat().st_size for p in self.directory.glob("*.gz") if p.is_file())

    @property
    def used_bytes(self) -> int:
        """Bytes currently used on disk by stored blobs."""
        return self._used

    def store(self, data: bytes) -> StoredPayload:
        """Hash ``data`` and (if enabled and within quota) store it as an inert blob."""
        truncated = len(data) > self.max_bytes
        content = data[: self.max_bytes]
        digest = hashlib.sha256(content).hexdigest()
        if not self.enabled:
            return StoredPayload(digest, len(content), False, truncated, None)
        filename = f"{digest}.gz"
        target = self.directory / filename
        with self._lock:
            if target.exists():
                return StoredPayload(digest, len(content), True, truncated, filename)
            blob = gzip.compress(content, compresslevel=6, mtime=0)
            if self._used + len(blob) > self.total_max_bytes:
                log.warning("payload store quota reached; not storing", extra={"sha256": digest})
                return StoredPayload(digest, len(content), False, truncated, None)
            tmp = self.directory / f".{digest}.tmp"
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(blob)
                os.chmod(tmp, 0o400)
                os.replace(tmp, target)
            except OSError as exc:
                log.error("payload store write failed", extra={"error": str(exc)})
                with contextlib.suppress(OSError):
                    tmp.unlink(missing_ok=True)
                return StoredPayload(digest, len(content), False, truncated, None)
            self._used += len(blob)
        return StoredPayload(digest, len(content), True, truncated, filename)

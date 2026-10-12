"""Small text helpers shared by sensors and engine (pure functions, no I/O)."""

from __future__ import annotations

import re
from urllib.parse import unquote_plus

URL_RE = re.compile(r"(?i)\b(?:https?|ftp|tftp)://[^\s'\"<>;|&`)\\{}]{1,2000}")


def extract_urls(text: str, limit: int = 50) -> list[str]:
    """Return URLs (http/https/ftp/tftp) found in ``text``, deduplicated in order."""
    seen: list[str] = []
    for match in URL_RE.findall(text or ""):
        url = match.rstrip(".,")
        if url and url not in seen:
            seen.append(url)
            if len(seen) >= limit:
                break
    return seen


def decode_deep(text: str, rounds: int = 3) -> str:
    """URL-decode repeatedly (attackers double-encode to dodge naive filters)."""
    current = text or ""
    for _ in range(rounds):
        try:
            decoded = unquote_plus(current)
        except (ValueError, TypeError):  # pragma: no cover - unquote is very tolerant
            break
        if decoded == current:
            break
        current = decoded
    return current


def shorten(text: str | None, limit: int = 160) -> str:
    """Single-line, length-capped rendering for explanations and tables."""
    flat = " ".join(str(text or "").split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"

"""The :class:`Finding` model shared by rules, ML, storage and reporting."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any

import pandas as pd

from honeyintel.engine.attack import technique

MAX_EVIDENCE = 50


class Severity(IntEnum):
    """Finding severity (higher is worse)."""

    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str | int) -> Severity:
        if isinstance(value, int):
            return cls(value)
        return cls[str(value).upper()]


@dataclass
class Finding:
    """A detection with everything an analyst needs to judge it.

    Attributes:
        rule_id: detector identifier (e.g. ``CRED_BRUTE_FORCE``).
        title: one-line human title.
        category: evaluation / grouping category (e.g. ``bruteforce``).
        severity: :class:`Severity`.
        confidence: 0..1 - how sure the detector is that the behaviour is what it claims.
        technique_id: MITRE ATT&CK technique ID.
        ips: involved source IPs (first is the primary actor).
        explanation: plain-English reason the detection fired.
        evidence: event IDs backing the finding (capped at 50).
        evidence_count: total number of supporting events.
        first_seen / last_seen: time span of the evidence.
        detector: ``rule`` or ``ml``.
        details: structured extras (counts, samples, URLs...).
        key: discriminator so one rule can emit several findings per IP.
    """

    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: float
    technique_id: str
    ips: list[str]
    explanation: str
    evidence: list[str]
    evidence_count: int
    first_seen: datetime
    last_seen: datetime
    detector: str = "rule"
    details: dict[str, Any] = field(default_factory=dict)
    key: str = ""

    def __post_init__(self) -> None:
        technique(self.technique_id)  # validate mapping early
        self.confidence = round(min(1.0, max(0.0, float(self.confidence))), 3)
        self.evidence = list(self.evidence)[:MAX_EVIDENCE]

    @property
    def technique_name(self) -> str:
        return technique(self.technique_id).name

    @property
    def tactic(self) -> str:
        return technique(self.technique_id).tactic

    @property
    def uid(self) -> str:
        """Stable identifier: same inputs -> same uid across detection runs."""
        basis = "|".join([self.rule_id, self.technique_id, self.key, ",".join(sorted(self.ips))])
        return hashlib.sha1(basis.encode(), usedforsecurity=False).hexdigest()

    def to_row(self, now: datetime) -> dict[str, Any]:
        """Row for the ``findings`` table."""
        return {
            "finding_uid": self.uid,
            "rule_id": self.rule_id,
            "title": self.title[:256],
            "category": self.category,
            "detector": self.detector,
            "severity": self.severity.label,
            "severity_score": int(self.severity),
            "confidence": self.confidence,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "ips": json.dumps(self.ips),
            "primary_ip": self.ips[0] if self.ips else "",
            "explanation": self.explanation,
            "evidence": json.dumps(self.evidence),
            "evidence_count": int(self.evidence_count),
            "first_seen": _naive(self.first_seen),
            "last_seen": _naive(self.last_seen),
            "details": json.dumps(self.details, default=str),
            "created_at": now,
        }


def _naive(ts: Any) -> datetime:
    value = pd.Timestamp(ts)
    if value.tzinfo is not None:
        value = value.tz_convert("UTC").tz_localize(None)
    return value.to_pydatetime()


def evidence_of(df: pd.DataFrame, limit: int = MAX_EVIDENCE) -> list[str]:
    """Event IDs of the earliest ``limit`` rows of ``df``."""
    if df.empty:
        return []
    return df.sort_values("ts")["event_id"].head(limit).astype(str).tolist()


def span(df: pd.DataFrame) -> tuple[datetime, datetime]:
    """(first, last) timestamp of ``df``."""
    return _naive(df["ts"].min()), _naive(df["ts"].max())


def ramp(value: float, low: float, high: float) -> float:
    """Linear 0..1 ramp between ``low`` and ``high`` (clamped)."""
    if high <= low:
        return 1.0 if value >= high else 0.0
    return min(1.0, max(0.0, (value - low) / (high - low)))

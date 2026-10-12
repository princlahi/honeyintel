"""SQLite storage (SQLAlchemy 2.x ORM).

* WAL journal + ``busy_timeout`` so the dashboard can read while the engine
  writes;
* :func:`with_retry` retries ``database is locked`` errors with exponential
  backoff (e.g. a long-running dashboard query during ingest);
* read-only engines open the file with ``mode=ro`` for the dashboard.
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, TypeVar

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    create_engine,
    event,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import NullPool

from honeyintel.logutil import get_logger

log = get_logger(__name__)

T = TypeVar("T")

TS_FMT = "%Y-%m-%d %H:%M:%S.%f"


def ts_param(value: datetime | None) -> str | None:
    """Format a datetime exactly as SQLAlchemy stores it in SQLite (sortable text)."""
    return None if value is None else value.strftime(TS_FMT)


class Base(DeclarativeBase):
    """Declarative base."""


class EventRow(Base):
    """One normalised honeypot event."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    sensor: Mapped[str] = mapped_column(String(16), nullable=False)
    sensor_id: Mapped[str | None] = mapped_column(String(64))
    event_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    attacker_session: Mapped[str | None] = mapped_column(String(32), index=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    src_port: Mapped[int | None] = mapped_column(Integer)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    username: Mapped[str | None] = mapped_column(String(256))
    password: Mapped[str | None] = mapped_column(String(256))
    auth_method: Mapped[str | None] = mapped_column(String(32))
    auth_success: Mapped[bool | None] = mapped_column(Boolean)
    command: Mapped[str | None] = mapped_column(Text)
    http_method: Mapped[str | None] = mapped_column(String(16))
    http_path: Mapped[str | None] = mapped_column(Text)
    http_status: Mapped[int | None] = mapped_column(Integer)
    user_agent: Mapped[str | None] = mapped_column(String(512))
    client_version: Mapped[str | None] = mapped_column(String(255))
    hassh: Mapped[str | None] = mapped_column(String(32))
    sha256: Mapped[str | None] = mapped_column(String(64))
    urls: Mapped[str | None] = mapped_column(Text)  # JSON list
    payload: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON object

    __table_args__ = (Index("ix_events_ip_ts", "src_ip", "ts"),)


class AttackerSessionRow(Base):
    """Events from one IP grouped by inactivity gap (see engine.sessions)."""

    __tablename__ = "attacker_sessions"

    session_key: Mapped[str] = mapped_column(String(32), primary_key=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    start_ts: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    end_ts: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    duration_s: Mapped[float] = mapped_column(Float, nullable=False)
    n_events: Mapped[int] = mapped_column(Integer, nullable=False)
    n_connections: Mapped[int] = mapped_column(Integer, nullable=False)
    sensors: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_ports: Mapped[str] = mapped_column(String(128), nullable=False)
    n_auth: Mapped[int] = mapped_column(Integer, nullable=False)
    n_auth_success: Mapped[int] = mapped_column(Integer, nullable=False)
    n_usernames: Mapped[int] = mapped_column(Integer, nullable=False)
    n_passwords: Mapped[int] = mapped_column(Integer, nullable=False)
    n_commands: Mapped[int] = mapped_column(Integer, nullable=False)
    n_http: Mapped[int] = mapped_column(Integer, nullable=False)
    client_version: Mapped[str | None] = mapped_column(String(255))
    hassh: Mapped[str | None] = mapped_column(String(32))


class IPInfoRow(Base):
    """Enrichment cache for one source IP."""

    __tablename__ = "ip_info"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    country_code: Mapped[str | None] = mapped_column(String(2))
    country: Mapped[str | None] = mapped_column(String(64))
    city: Mapped[str | None] = mapped_column(String(128))
    latitude: Mapped[float | None] = mapped_column(Float)
    longitude: Mapped[float | None] = mapped_column(Float)
    asn: Mapped[int | None] = mapped_column(Integer)
    as_org: Mapped[str | None] = mapped_column(String(256))
    rdns: Mapped[str | None] = mapped_column(String(256))
    is_hosting: Mapped[bool] = mapped_column(Boolean, default=False)
    hosting_provider: Mapped[str | None] = mapped_column(String(128))
    source: Mapped[str] = mapped_column(String(32), default="none")
    enriched_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class FindingRow(Base):
    """A detection result (rule or ML)."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_uid: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    detector: Mapped[str] = mapped_column(String(8), nullable=False, default="rule")
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    severity_score: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    technique_id: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    technique_name: Mapped[str] = mapped_column(String(128), nullable=False)
    tactic: Mapped[str] = mapped_column(String(64), nullable=False)
    ips: Mapped[str] = mapped_column(Text, nullable=False)  # JSON list
    primary_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)  # JSON list of event_ids
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class ClusterRow(Base):
    """A behavioural campaign cluster."""

    __tablename__ = "clusters"

    cluster_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    n_members: Mapped[int] = mapped_column(Integer, nullable=False)
    members: Mapped[str] = mapped_column(Text, nullable=False)  # JSON list
    profile: Mapped[str] = mapped_column(Text, nullable=False)  # JSON dict of median features


class IPScoreRow(Base):
    """Per-IP ML output: anomaly score, cluster and 2-D projection."""

    __tablename__ = "ip_scores"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False)
    cluster_id: Mapped[int] = mapped_column(Integer, nullable=False)
    x: Mapped[float] = mapped_column(Float, nullable=False)
    y: Mapped[float] = mapped_column(Float, nullable=False)
    features: Mapped[str] = mapped_column(Text, nullable=False)


class IndicatorRow(Base):
    """Deduplicated indicator of compromise / attack."""

    __tablename__ = "indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False)
    n_sources: Mapped[int] = mapped_column(Integer, nullable=False)
    sources: Mapped[str] = mapped_column(Text, nullable=False)  # JSON list (capped)
    context: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    __table_args__ = (Index("ux_indicator_kind_value", "kind", "value", unique=True),)


class IngestStateRow(Base):
    """Per-file ingest offset (makes repeated ingests incremental)."""

    __tablename__ = "ingest_state"

    path: Mapped[str] = mapped_column(String(1024), primary_key=True)
    offset: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    head_sha: Mapped[str | None] = mapped_column(String(64))
    complete: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class DetectionRunRow(Base):
    """Bookkeeping for each detection run."""

    __tablename__ = "detection_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    finished_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    n_events: Mapped[int] = mapped_column(Integer, nullable=False)
    n_ips: Mapped[int] = mapped_column(Integer, nullable=False)
    n_findings: Mapped[int] = mapped_column(Integer, nullable=False)
    n_clusters: Mapped[int] = mapped_column(Integer, nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")


def _set_pragmas(readonly: bool) -> Callable[[Any, Any], None]:
    def on_connect(dbapi_conn: Any, _record: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA busy_timeout=30000")
        if not readonly:
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()

    return on_connect


def make_engine(db_path: str | Path, readonly: bool = False) -> Engine:
    """Create a SQLite engine with WAL and a busy timeout.

    Args:
        db_path: database file path.
        readonly: open the file read-only (dashboard).
    """
    path = Path(db_path)
    if readonly:
        url = f"sqlite:///file:{path.as_posix()}?mode=ro&uri=true"
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{path.as_posix()}"
    # NullPool: every connection is closed when released. Opening a local SQLite file is
    # cheap, and no handles linger (Windows file locks, ResourceWarnings on 3.13+).
    engine = create_engine(url, future=True, poolclass=NullPool, connect_args={"timeout": 30})
    event.listen(engine, "connect", _set_pragmas(readonly))
    return engine


def init_db(engine: Engine) -> None:
    """Create all tables (idempotent)."""
    Base.metadata.create_all(engine)


def is_lock_error(exc: BaseException) -> bool:
    text = str(exc).lower()
    return isinstance(exc, OperationalError) and ("locked" in text or "busy" in text)


def with_retry[T](fn: Callable[[], T], retries: int = 8, base_delay: float = 0.25) -> T:
    """Call ``fn`` retrying SQLite lock errors with jittered exponential backoff."""
    attempt = 0
    while True:
        try:
            return fn()
        except OperationalError as exc:
            if not is_lock_error(exc) or attempt >= retries:
                raise
            delay = base_delay * (2**attempt) * (0.5 + random.random())
            log.warning("database locked, retrying", extra={"attempt": attempt + 1, "delay_s": round(delay, 2)})
            time.sleep(delay)
            attempt += 1

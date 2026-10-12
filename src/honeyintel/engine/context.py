"""Detection context: events loaded once into DataFrames shared by all rules."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from typing import Any

import pandas as pd
from sqlalchemy import text
from sqlalchemy.engine import Engine

from honeyintel.config import RulesConfig
from honeyintel.engine.db import ts_param

EVENT_COLUMNS = (
    "event_id, ts, sensor, event_type, session_id, attacker_session, src_ip, src_port, dst_port, "
    "username, password, auth_method, auth_success, command, http_method, http_path, http_status, "
    "user_agent, client_version, hassh, sha256, urls, payload"
)


def _json(value: Any, default: Any) -> Any:
    if not isinstance(value, str) or not value:
        return default
    try:
        return json.loads(value)
    except ValueError:
        return default


def prepare_events(df: pd.DataFrame) -> pd.DataFrame:
    """Normalise dtypes and expand the payload fields rules need."""
    df = df.copy()
    df["ts"] = pd.to_datetime(df["ts"])
    df["auth_success"] = df["auth_success"].fillna(0).astype(bool)
    for col in ("username", "password", "command", "http_path", "user_agent", "client_version", "hassh"):
        df[col] = df[col].astype(object).where(df[col].notna(), None)
    df["url_list"] = [_json(v, []) for v in df["urls"]]
    is_http = df["event_type"].eq("http.request")
    is_fwd = df["event_type"].eq("ssh.forward_request")
    payloads = [_json(p, {}) if (h or f) else {} for p, h, f in zip(df["payload"], is_http, is_fwd, strict=True)]
    df["http_query"] = [str(p.get("query", "")) for p in payloads]
    df["http_body"] = [str(p.get("body", "")) for p in payloads]
    df["http_headers"] = [p.get("headers") if isinstance(p.get("headers"), dict) else {} for p in payloads]
    df["honeytoken"] = [p.get("honeytoken") for p in payloads]
    df["dest_host"] = [p.get("dest_host") for p in payloads]
    df["dest_port"] = [p.get("dest_port") for p in payloads]
    return df.drop(columns=["payload"]).sort_values("ts", kind="mergesort").reset_index(drop=True)


@dataclass
class DetectionContext:
    """Everything a rule needs, pre-loaded."""

    events: pd.DataFrame
    cfg: RulesConfig = field(default_factory=RulesConfig)
    ip_info: pd.DataFrame = field(default_factory=pd.DataFrame)

    @classmethod
    def load(
        cls,
        engine: Engine,
        cfg: RulesConfig,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> DetectionContext:
        """Load events (optionally within ``[since, until]``) from the database."""
        where, params = [], {}
        if since is not None:
            where.append("ts >= :since")
            params["since"] = ts_param(since)
        if until is not None:
            where.append("ts <= :until")
            params["until"] = ts_param(until)
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        with engine.connect() as conn:
            events = pd.read_sql_query(text(f"SELECT {EVENT_COLUMNS} FROM events{clause}"), conn, params=params)
            ip_info = pd.read_sql_query(text("SELECT * FROM ip_info"), conn)
        return cls(prepare_events(events), cfg, ip_info)

    @classmethod
    def from_events(
        cls, events: list[dict[str, Any]] | pd.DataFrame, cfg: RulesConfig | None = None
    ) -> DetectionContext:
        """Build a context from normalised rows (tests, evaluation)."""
        df = events if isinstance(events, pd.DataFrame) else pd.DataFrame(events)
        for col in [c.strip() for c in EVENT_COLUMNS.split(",")]:
            if col not in df.columns:
                df[col] = None
        if "payload" in df.columns:
            df["payload"] = [p if isinstance(p, str) else json.dumps(p or {}) for p in df["payload"]]
        return cls(prepare_events(df), cfg or RulesConfig())

    # ------------------------------------------------------------------ views

    def of_type(self, event_type: str) -> pd.DataFrame:
        return self.events[self.events["event_type"] == event_type]

    @cached_property
    def auth(self) -> pd.DataFrame:
        """Password-bearing authentication attempts (public-key probes excluded)."""
        df = self.of_type("auth.attempt")
        return df[df["auth_method"].fillna("password") != "publickey"]

    @cached_property
    def commands(self) -> pd.DataFrame:
        return self.of_type("shell.command")

    @cached_property
    def http(self) -> pd.DataFrame:
        return self.of_type("http.request")

    @cached_property
    def ips(self) -> list[str]:
        return sorted(self.events["src_ip"].unique().tolist())

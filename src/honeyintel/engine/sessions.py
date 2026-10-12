"""Session reconstruction: group events into per-attacker sessions.

Two levels of grouping exist:

* **connection** (``events.session_id``): assigned by the sensor, one per TCP
  connection; authoritative for ordering events inside a connection.
* **attacker session** (``events.attacker_session``): all events from one
  source IP, across sensors and connections, split whenever the IP is silent
  for longer than ``session_gap_minutes`` (default 30). A brute-forcer that
  opens 200 short TCP connections in ten minutes becomes *one* attacker
  session, which is the unit analysts reason about.

The key is a stable hash of (IP, session start), so re-running sessionisation
on the same data yields the same keys.
"""

from __future__ import annotations

import hashlib

import pandas as pd
from sqlalchemy import delete
from sqlalchemy.engine import Engine

from honeyintel.engine.db import AttackerSessionRow, with_retry
from honeyintel.logutil import get_logger

log = get_logger(__name__)


def session_key(ip: str, start: pd.Timestamp) -> str:
    """Stable attacker-session identifier."""
    digest = hashlib.sha1(f"{ip}|{start.isoformat()}".encode(), usedforsecurity=False).hexdigest()
    return f"S{digest[:15]}"


def assign_sessions(df: pd.DataFrame, gap_minutes: float) -> pd.Series:
    """Return an attacker-session key for every row of ``df`` (needs ``src_ip`` and ``ts``)."""
    if df.empty:
        return pd.Series([], index=df.index, dtype="object")
    order = df[["src_ip", "ts"]].sort_values(["src_ip", "ts"], kind="mergesort")
    same_ip = order["src_ip"].eq(order["src_ip"].shift())
    gap = order["ts"].diff() > pd.Timedelta(minutes=gap_minutes)
    seq = (~same_ip | gap).cumsum()
    starts = order.groupby(seq)["ts"].transform("min")
    first_ip = order.groupby(seq)["src_ip"].transform("first")
    pairs = pd.DataFrame({"seq": seq, "ip": first_ip, "start": starts}).drop_duplicates("seq")
    keys = {row.seq: session_key(row.ip, row.start) for row in pairs.itertuples(index=False)}
    return seq.map(keys).reindex(df.index)


def _join_unique(values: pd.Series) -> str:
    return ",".join(sorted({str(v) for v in values.dropna()}))


def summarize_sessions(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate events (with ``attacker_session``) into one row per attacker session."""
    g = df.groupby("attacker_session", sort=False)
    out = g.agg(
        src_ip=("src_ip", "first"),
        start_ts=("ts", "min"),
        end_ts=("ts", "max"),
        n_events=("event_id", "size"),
        n_connections=("session_id", "nunique"),
    )
    out["duration_s"] = (out["end_ts"] - out["start_ts"]).dt.total_seconds()
    out["sensors"] = g["sensor"].agg(_join_unique)
    out["dst_ports"] = g["dst_port"].agg(lambda s: ",".join(str(int(p)) for p in sorted(set(s.dropna()))))
    auth = df[df["event_type"] == "auth.attempt"]
    ag = auth.groupby("attacker_session")
    out["n_auth"] = ag.size()
    out["n_auth_success"] = ag["auth_success"].sum()
    out["n_usernames"] = ag["username"].nunique()
    out["n_passwords"] = ag["password"].nunique()
    out["n_commands"] = df[df["event_type"] == "shell.command"].groupby("attacker_session").size()
    out["n_http"] = df[df["event_type"] == "http.request"].groupby("attacker_session").size()
    out["client_version"] = (
        df[df["event_type"] == "client.version"].groupby("attacker_session")["client_version"].first()
    )
    out["hassh"] = df[df["event_type"] == "client.kex"].groupby("attacker_session")["hassh"].first()
    for col in ("n_auth", "n_auth_success", "n_usernames", "n_passwords", "n_commands", "n_http"):
        out[col] = out[col].fillna(0).astype(int)
    out = out.reset_index().rename(columns={"attacker_session": "session_key"})
    return out


def build_sessions(engine: Engine, gap_minutes: float, retries: int = 8) -> int:
    """Recompute attacker sessions for all events. Returns the number of sessions."""
    cols = "id, event_id, ts, src_ip, session_id, sensor, dst_port, event_type, username, password, auth_success, client_version, hassh"
    with engine.connect() as conn:
        df = pd.read_sql_query(f"SELECT {cols} FROM events", conn, parse_dates=["ts"])
    if df.empty:
        with engine.begin() as conn:
            conn.execute(delete(AttackerSessionRow))
        return 0
    df["attacker_session"] = assign_sessions(df, gap_minutes)
    sessions = summarize_sessions(df)
    records = []
    for row in sessions.itertuples(index=False):
        records.append(
            {
                "session_key": row.session_key,
                "src_ip": row.src_ip,
                "start_ts": row.start_ts.to_pydatetime(),
                "end_ts": row.end_ts.to_pydatetime(),
                "duration_s": float(row.duration_s),
                "n_events": int(row.n_events),
                "n_connections": int(row.n_connections),
                "sensors": row.sensors,
                "dst_ports": row.dst_ports,
                "n_auth": int(row.n_auth),
                "n_auth_success": int(row.n_auth_success),
                "n_usernames": int(row.n_usernames),
                "n_passwords": int(row.n_passwords),
                "n_commands": int(row.n_commands),
                "n_http": int(row.n_http),
                "client_version": None if pd.isna(row.client_version) else str(row.client_version),
                "hassh": None if pd.isna(row.hassh) else str(row.hassh),
            }
        )
    mapping = list(zip(df["id"].astype(int).tolist(), df["attacker_session"].astype(str).tolist(), strict=True))

    def write() -> None:
        with engine.begin() as conn:
            conn.execute(delete(AttackerSessionRow))
            for start in range(0, len(records), 5000):
                conn.execute(AttackerSessionRow.__table__.insert(), records[start : start + 5000])
            conn.exec_driver_sql("DROP TABLE IF EXISTS _sess_map")
            conn.exec_driver_sql("CREATE TEMP TABLE _sess_map (id INTEGER PRIMARY KEY, sess TEXT)")
            conn.exec_driver_sql("INSERT INTO _sess_map (id, sess) VALUES (?, ?)", mapping)
            conn.exec_driver_sql(
                "UPDATE events SET attacker_session = (SELECT sess FROM _sess_map m WHERE m.id = events.id) "
                "WHERE id IN (SELECT id FROM _sess_map)"
            )
            conn.exec_driver_sql("DROP TABLE _sess_map")

    with_retry(write, retries)
    log.info("sessions rebuilt", extra={"sessions": len(records), "events": len(df)})
    return len(records)

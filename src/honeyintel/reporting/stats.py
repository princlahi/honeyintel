"""Read-side queries shared by the report generator and the dashboard.

All functions take an SQLAlchemy engine and an optional ``[start, end]``
range of naive-UTC datetimes and return pandas DataFrames / dicts.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import pandas as pd
from sqlalchemy import text
from sqlalchemy.engine import Engine

from honeyintel.engine.attack import tactic_rank
from honeyintel.engine.db import ts_param
from honeyintel.engine.enrich import geo_attribution


def _range(start: datetime | None, end: datetime | None, col: str = "ts") -> tuple[str, dict[str, Any]]:
    clauses, params = [], {}
    if start is not None:
        clauses.append(f"{col} >= :start")
        params["start"] = ts_param(start)
    if end is not None:
        clauses.append(f"{col} <= :end")
        params["end"] = ts_param(end)
    return (" AND ".join(clauses) or "1=1"), params


def _df(engine: Engine, sql: str, params: dict[str, Any] | None = None, dates: list[str] | None = None) -> pd.DataFrame:
    with engine.connect() as conn:
        return pd.read_sql_query(text(sql), conn, params=params or {}, parse_dates=dates)


def data_bounds(engine: Engine) -> tuple[datetime | None, datetime | None]:
    """Earliest and latest event timestamps."""
    df = _df(engine, "SELECT MIN(ts) AS lo, MAX(ts) AS hi FROM events", dates=["lo", "hi"])
    if df.empty or pd.isna(df.at[0, "lo"]):
        return None, None
    return df.at[0, "lo"].to_pydatetime(), df.at[0, "hi"].to_pydatetime()


def summary(engine: Engine, start: datetime | None = None, end: datetime | None = None) -> dict[str, Any]:
    """Headline numbers for a time range."""
    where, params = _range(start, end)
    row = _df(
        engine,
        f"""SELECT COUNT(*) AS events, COUNT(DISTINCT src_ip) AS ips,
                   SUM(event_type='auth.attempt') AS auth, SUM(event_type='auth.attempt' AND auth_success=1) AS auth_ok,
                   SUM(event_type='shell.command') AS commands, SUM(event_type='http.request') AS http,
                   SUM(event_type='connection.open') AS connections, SUM(event_type='payload.capture') AS payloads,
                   COUNT(DISTINCT attacker_session) AS sessions, MIN(ts) AS first, MAX(ts) AS last
            FROM events WHERE {where}""",
        params,
    ).iloc[0]
    countries = _df(
        engine,
        f"""SELECT COUNT(DISTINCT i.country_code) AS n FROM ip_info i
            WHERE i.country_code IS NOT NULL AND i.ip IN (SELECT DISTINCT src_ip FROM events WHERE {where})""",
        params,
    ).iloc[0]["n"]
    sensors = _df(
        engine, f"SELECT sensor, COUNT(*) AS n FROM events WHERE {where} GROUP BY sensor ORDER BY n DESC", params
    )
    out = {
        k: (int(row[k]) if pd.notna(row[k]) else 0)
        for k in ("events", "ips", "auth", "auth_ok", "commands", "http", "connections", "payloads", "sessions")
    }
    out["countries"] = int(countries or 0)
    out["first"] = row["first"]
    out["last"] = row["last"]
    out["sensors"] = dict(zip(sensors["sensor"], sensors["n"].astype(int), strict=True))
    return out


def timeline(
    engine: Engine, start: datetime | None = None, end: datetime | None = None, freq: str = "h"
) -> pd.DataFrame:
    """Event counts per time bucket and sensor (columns: bucket, sensor, count)."""
    where, params = _range(start, end)
    df = _df(engine, f"SELECT ts, sensor FROM events WHERE {where}", params, dates=["ts"])
    if df.empty:
        return pd.DataFrame(columns=["bucket", "sensor", "count"])
    df["bucket"] = df["ts"].dt.floor(freq)
    return df.groupby(["bucket", "sensor"]).size().reset_index(name="count")


def top_values(
    engine: Engine,
    column: str,
    event_type: str,
    start: datetime | None = None,
    end: datetime | None = None,
    n: int = 10,
) -> pd.DataFrame:
    """Most frequent values of ``column`` among ``event_type`` events (value, count, ips)."""
    allowed = {
        "username",
        "password",
        "command",
        "http_path",
        "user_agent",
        "client_version",
        "hassh",
        "dst_port",
        "sha256",
    }
    if column not in allowed:
        raise ValueError(f"column not allowed: {column}")
    where, params = _range(start, end)
    params.update(et=event_type, n=n)
    return _df(
        engine,
        f"""SELECT {column} AS value, COUNT(*) AS count, COUNT(DISTINCT src_ip) AS ips FROM events
            WHERE event_type = :et AND {column} IS NOT NULL AND {where}
            GROUP BY {column} ORDER BY count DESC LIMIT :n""",
        params,
    )


def top_credentials(
    engine: Engine, start: datetime | None = None, end: datetime | None = None, n: int = 10
) -> pd.DataFrame:
    """Most tried username/password pairs."""
    where, params = _range(start, end)
    params["n"] = n
    return _df(
        engine,
        f"""SELECT username, password, COUNT(*) AS count, COUNT(DISTINCT src_ip) AS ips FROM events
            WHERE event_type='auth.attempt' AND password IS NOT NULL AND {where}
            GROUP BY username, password ORDER BY count DESC LIMIT :n""",
        params,
    )


def top_ports(engine: Engine, start: datetime | None = None, end: datetime | None = None) -> pd.DataFrame:
    """Connections per targeted port and sensor."""
    where, params = _range(start, end)
    return _df(
        engine,
        f"""SELECT dst_port AS port, sensor, COUNT(*) AS connections, COUNT(DISTINCT src_ip) AS ips FROM events
            WHERE event_type='connection.open' AND {where} GROUP BY dst_port, sensor ORDER BY connections DESC""",
        params,
    )


def geo(engine: Engine, start: datetime | None = None, end: datetime | None = None) -> pd.DataFrame:
    """Per-IP event counts joined with enrichment."""
    where, params = _range(start, end, "e.ts")
    return _df(
        engine,
        f"""SELECT e.src_ip AS ip, COUNT(*) AS events, i.country_code, i.country, i.city, i.latitude, i.longitude,
                   i.asn, i.as_org, i.is_hosting, i.hosting_provider, i.rdns
            FROM events e LEFT JOIN ip_info i ON i.ip = e.src_ip
            WHERE {where} GROUP BY e.src_ip ORDER BY events DESC""",
        params,
    )


def geo_credits(engine: Engine) -> list[str]:
    """Licence credit lines for the GeoIP databases that supplied any of the stored enrichment."""
    sources = _df(engine, "SELECT DISTINCT source FROM ip_info")
    return geo_attribution(sources["source"].tolist()) if not sources.empty else []


def country_counts(geo_df: pd.DataFrame) -> pd.DataFrame:
    """IPs and events per country from :func:`geo` output."""
    if geo_df.empty:
        return pd.DataFrame(columns=["country", "country_code", "ips", "events"])
    df = geo_df.assign(country=geo_df["country"].fillna("Unknown"), country_code=geo_df["country_code"].fillna("--"))
    return (
        df.groupby(["country", "country_code"])
        .agg(ips=("ip", "nunique"), events=("events", "sum"))
        .reset_index()
        .sort_values(["ips", "events"], ascending=False)
    )


def asn_counts(geo_df: pd.DataFrame) -> pd.DataFrame:
    """IPs per autonomous system, with hosting tag."""
    if geo_df.empty:
        return pd.DataFrame(columns=["asn", "as_org", "is_hosting", "ips", "events"])
    df = geo_df.dropna(subset=["asn"])
    if df.empty:
        return pd.DataFrame(columns=["asn", "as_org", "is_hosting", "ips", "events"])
    return (
        df.groupby(["asn", "as_org"])
        .agg(is_hosting=("is_hosting", "max"), ips=("ip", "nunique"), events=("events", "sum"))
        .reset_index()
        .sort_values(["ips", "events"], ascending=False)
    )


def findings(engine: Engine, start: datetime | None = None, end: datetime | None = None) -> pd.DataFrame:
    """Findings overlapping ``[start, end]`` with parsed JSON columns."""
    clauses, params = [], {}
    if start is not None:
        clauses.append("last_seen >= :start")
        params["start"] = ts_param(start)
    if end is not None:
        clauses.append("first_seen <= :end")
        params["end"] = ts_param(end)
    where = " AND ".join(clauses) or "1=1"
    df = _df(
        engine,
        f"SELECT * FROM findings WHERE {where} ORDER BY severity_score DESC, confidence DESC, first_seen",
        params,
        dates=["first_seen", "last_seen", "created_at"],
    )
    if df.empty:
        return df
    df["ips"] = df["ips"].map(json.loads)
    df["evidence"] = df["evidence"].map(json.loads)
    df["details"] = df["details"].map(json.loads)
    return df


def technique_coverage(findings_df: pd.DataFrame) -> pd.DataFrame:
    """ATT&CK coverage: one row per technique with findings, IPs and max severity."""
    cols = ["tactic", "technique_id", "technique_name", "findings", "ips", "max_severity"]
    if findings_df.empty:
        return pd.DataFrame(columns=cols)
    rows = []
    for (tactic, tid, name), grp in findings_df.groupby(["tactic", "technique_id", "technique_name"]):
        ips = {ip for lst in grp["ips"] for ip in lst}
        top = grp.sort_values("severity_score", ascending=False).iloc[0]["severity"]
        rows.append(
            {
                "tactic": tactic,
                "technique_id": tid,
                "technique_name": name,
                "findings": len(grp),
                "ips": len(ips),
                "max_severity": top,
            }
        )
    df = pd.DataFrame(rows, columns=cols)
    df["_rank"] = df["tactic"].map(tactic_rank)
    return df.sort_values(["_rank", "findings"], ascending=[True, False]).drop(columns="_rank").reset_index(drop=True)


def notable_attackers(
    engine: Engine, start: datetime | None = None, end: datetime | None = None, n: int = 10
) -> pd.DataFrame:
    """Rank attacker IPs by the severity of their findings, then activity."""
    f = findings(engine, start, end)
    g = geo(engine, start, end)
    if g.empty:
        return pd.DataFrame()
    if f.empty:
        # same columns as the normal path: report templates require every one of them
        g = g.assign(score=0, n_findings=0, max_severity="", techniques="", titles="", campaign="n/a")
        return g.head(n)
    rows = []
    for _, row in f.iterrows():
        for ip in row["ips"][:1]:
            rows.append(
                {
                    "ip": ip,
                    "sev": int(row["severity_score"]),
                    "tid": row["technique_id"],
                    "title": row["title"],
                    "sevlabel": row["severity"],
                }
            )
    per = pd.DataFrame(rows)
    agg = per.groupby("ip").agg(
        score=("sev", lambda s: int((s**2).sum())),
        n_findings=("sev", "size"),
        max_score=("sev", "max"),
        techniques=("tid", lambda s: ", ".join(sorted(set(s)))),
        titles=("title", lambda s: "; ".join(sorted(set(s))[:4])),
    )
    sev_names = {1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}
    agg["max_severity"] = agg["max_score"].map(sev_names)
    out = g.merge(agg, left_on="ip", right_index=True, how="inner")
    clusters = campaigns(engine)
    if not clusters["ips"].empty:
        labels = clusters["clusters"].set_index("cluster_id")["label"].to_dict()
        cmap = clusters["ips"].set_index("ip")["cluster_id"].map(lambda c: labels.get(c, "unclustered"))
        out["campaign"] = out["ip"].map(cmap).fillna("unclustered")
    else:
        out["campaign"] = "n/a"
    return out.sort_values(["score", "events"], ascending=False).head(n).reset_index(drop=True)


def campaigns(engine: Engine) -> dict[str, pd.DataFrame]:
    """Clusters and per-IP ML output."""
    clusters = _df(engine, "SELECT * FROM clusters ORDER BY n_members DESC")
    if not clusters.empty:
        clusters["members"] = clusters["members"].map(json.loads)
        clusters["profile"] = clusters["profile"].map(json.loads)
    ips = _df(engine, "SELECT * FROM ip_scores")
    return {"clusters": clusters, "ips": ips}


def ip_profile(engine: Engine, ip: str) -> dict[str, Any]:
    """Enrichment, ML scores and counts for one IP."""
    info = _df(engine, "SELECT * FROM ip_info WHERE ip = :ip", {"ip": ip})
    score = _df(engine, "SELECT * FROM ip_scores WHERE ip = :ip", {"ip": ip})
    counts = _df(
        engine,
        "SELECT event_type, COUNT(*) AS n FROM events WHERE src_ip = :ip GROUP BY event_type",
        {"ip": ip},
    )
    return {
        "info": info.iloc[0].to_dict() if not info.empty else {},
        "score": score.iloc[0].to_dict() if not score.empty else {},
        "counts": dict(zip(counts["event_type"], counts["n"].astype(int), strict=True)),
    }


def ip_events(engine: Engine, ip: str, limit: int = 5000) -> pd.DataFrame:
    """Every event from one IP in order (session replay)."""
    df = _df(
        engine,
        """SELECT event_id, ts, sensor, event_type, session_id, attacker_session, dst_port, username, password,
                  auth_method, auth_success, command, http_method, http_path, http_status, user_agent,
                  client_version, hassh, sha256, urls, payload
           FROM events WHERE src_ip = :ip ORDER BY ts, id LIMIT :limit""",
        {"ip": ip, "limit": limit},
        dates=["ts"],
    )
    return df


def indicators(engine: Engine, kind: str | None = None) -> pd.DataFrame:
    """Stored indicators (optionally of one kind)."""
    where, params = ("kind = :kind", {"kind": kind}) if kind else ("1=1", {})
    return _df(
        engine, f"SELECT * FROM indicators WHERE {where} ORDER BY count DESC", params, dates=["first_seen", "last_seen"]
    )

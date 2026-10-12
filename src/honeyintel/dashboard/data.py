"""Data shaping for the dashboard (no Streamlit imports - unit tested)."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pandas as pd

from honeyintel.engine.attack import TACTIC_ORDER
from honeyintel.reporting.anonymize import anonymize_text
from honeyintel.textutil import shorten

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def heatmap_matrix(findings: pd.DataFrame) -> pd.DataFrame:
    """Tactic x technique matrix of distinct IP counts (rows in kill-chain order)."""
    if findings.empty:
        return pd.DataFrame()
    rows = []
    for _, f in findings.iterrows():
        for ip in f["ips"]:
            rows.append({"tactic": f["tactic"], "technique": f"{f['technique_id']} {f['technique_name']}", "ip": ip})
    df = pd.DataFrame(rows)
    matrix = df.groupby(["tactic", "technique"])["ip"].nunique().unstack(fill_value=0)
    order = [t for t in TACTIC_ORDER if t in matrix.index]
    return matrix.reindex(order)


def filter_findings(
    findings: pd.DataFrame,
    severities: list[str] | None = None,
    categories: list[str] | None = None,
    techniques: list[str] | None = None,
    ip_query: str = "",
    min_confidence: float = 0.0,
) -> pd.DataFrame:
    """Apply the findings-table filters."""
    if findings.empty:
        return findings
    df = findings
    if severities:
        df = df[df["severity"].isin(severities)]
    if categories:
        df = df[df["category"].isin(categories)]
    if techniques:
        df = df[df["technique_id"].isin(techniques)]
    if ip_query:
        q = ip_query.strip()
        df = df[df["ips"].map(lambda ips: any(q in ip for ip in ips))]
    if min_confidence:
        df = df[df["confidence"] >= min_confidence]
    return df


def event_summary(row: dict[str, Any]) -> str:
    """One readable line describing an event, for the session replay."""
    et = row.get("event_type")
    payload = row.get("payload")
    p = json.loads(payload) if isinstance(payload, str) and payload else {}
    if et == "connection.open":
        return f"connected to port {row.get('dst_port')}"
    if et == "connection.close":
        return f"disconnected after {p.get('duration_s', '?')}s ({p.get('reason', '')})"
    if et == "client.version":
        return f"client version {row.get('client_version')}"
    if et == "client.kex":
        return f"HASSH {row.get('hassh')}"
    if et == "auth.attempt":
        ok = "ACCEPTED" if row.get("auth_success") else "failed"
        if row.get("auth_method") == "publickey":
            return f"public key for '{row.get('username')}' ({p.get('key_fingerprint', '')}) - {ok}"
        return f"login '{row.get('username')}' / '{row.get('password')}' via {row.get('auth_method')} - {ok}"
    if et == "shell.command":
        return f"$ {row.get('command')}"
    if et == "http.request":
        return f"{row.get('http_method')} {shorten(row.get('http_path'), 120)} -> {row.get('http_status')}  [{shorten(row.get('user_agent'), 60)}]"
    if et == "payload.capture":
        return f"payload captured sha256={row.get('sha256')} size={p.get('size')} ({p.get('source')})"
    if et == "ssh.forward_request":
        return f"port-forward request to {p.get('dest_host')}:{p.get('dest_port')} (refused)"
    if et == "sensor.ratelimit":
        return f"rate limited ({p.get('reason')})"
    if et == "protocol.error":
        return f"protocol error: {p.get('error')}"
    return str(et)


def replay(events: pd.DataFrame, anon: Callable[[str], str] | None = None) -> pd.DataFrame:
    """Ordered, human-readable timeline of everything one IP did."""
    if events.empty:
        return pd.DataFrame(columns=["time", "session", "sensor", "event", "detail"])
    out = pd.DataFrame(
        {
            "time": events["ts"].dt.strftime("%Y-%m-%d %H:%M:%S"),
            "session": events["attacker_session"].fillna("-"),
            "connection": events["session_id"].str[:8],
            "sensor": events["sensor"],
            "event": events["event_type"],
            "detail": [event_summary(r) for r in events.to_dict(orient="records")],
        }
    )
    if anon is not None:
        out["detail"] = out["detail"].map(lambda t: anonymize_text(t, anon))
    return out


def severity_counts(findings: pd.DataFrame) -> dict[str, int]:
    """Counts per severity in canonical order."""
    if findings.empty:
        return dict.fromkeys(SEVERITY_ORDER, 0)
    counts = findings["severity"].value_counts()
    return {s: int(counts.get(s, 0)) for s in SEVERITY_ORDER}


def cluster_points(ip_scores: pd.DataFrame, clusters: pd.DataFrame) -> pd.DataFrame:
    """2-D projection points labelled with campaign names (noise = 'unclustered')."""
    if ip_scores.empty:
        return pd.DataFrame(columns=["ip", "x", "y", "campaign", "anomaly_score", "is_anomaly"])
    labels = clusters.set_index("cluster_id")["label"].to_dict() if not clusters.empty else {}
    df = ip_scores.copy()
    df["campaign"] = df["cluster_id"].map(lambda c: f"#{c} {labels[c]}" if c in labels else "unclustered")
    return df[["ip", "x", "y", "campaign", "anomaly_score", "is_anomaly"]]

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


def replay(
    events: pd.DataFrame,
    anon: Callable[[str], str] | None = None,
    mask_secret: Callable[[str], str] | None = None,
) -> pd.DataFrame:
    """Ordered, human-readable timeline of everything one IP did.

    ``anon`` rewrites IPs inside the text; ``mask_secret`` masks passwords (for screenshots).
    """
    if events.empty:
        return pd.DataFrame(columns=["time", "session", "sensor", "event", "detail"])
    if mask_secret is not None:
        events = events.assign(password=events["password"].map(lambda v: mask_secret(str(v)) if pd.notna(v) else v))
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


def yes_no(values: pd.Series) -> pd.Series:
    """Render booleans / 0-1 integers as 'yes' / 'no' (missing -> 'no')."""
    return values.map(lambda v: "yes" if pd.notna(v) and bool(v) else "no")


def _campaign_labels(clusters: pd.DataFrame) -> dict[int, str]:
    return clusters.set_index("cluster_id")["label"].to_dict() if not clusters.empty else {}


def campaign_name(cluster_id: int, labels: dict[int, str]) -> str:
    """'#3 Password sprayers', or 'unclustered' for HDBSCAN noise (-1)."""
    return f"#{cluster_id} {labels[cluster_id]}" if cluster_id in labels else "unclustered"


def cluster_points(ip_scores: pd.DataFrame, clusters: pd.DataFrame) -> pd.DataFrame:
    """2-D projection points with campaign names and an anomaly/normal status.

    Sorted by campaign id with 'unclustered' last, so the chart legend reads in order.
    """
    cols = ["ip", "x", "y", "campaign", "anomaly_score", "status"]
    if ip_scores.empty:
        return pd.DataFrame(columns=cols)
    labels = _campaign_labels(clusters)
    df = ip_scores.copy()
    df["campaign"] = df["cluster_id"].map(lambda c: campaign_name(c, labels))
    df["status"] = df["is_anomaly"].map(lambda v: "anomaly" if bool(v) else "normal")
    df["_unclustered"] = df["cluster_id"] < 0
    df = df.sort_values(["_unclustered", "cluster_id", "ip"], kind="mergesort")
    return df[cols].reset_index(drop=True)


def asn_table(asns: pd.DataFrame) -> pd.DataFrame:
    """'Top networks' table with readable headers and yes/no hosting."""
    cols = {"asn": "ASN", "as_org": "Network", "is_hosting": "Hosting / cloud", "ips": "IPs", "events": "Events"}
    if asns.empty:
        return pd.DataFrame(columns=list(cols.values()))
    out = asns.assign(asn=asns["asn"].map(lambda a: f"AS{int(a)}"), is_hosting=yes_no(asns["is_hosting"]))
    return out[list(cols)].rename(columns=cols).reset_index(drop=True)


def country_table(countries: pd.DataFrame) -> pd.DataFrame:
    """'Top countries' table with readable headers."""
    cols = {"country": "Country", "country_code": "Code", "ips": "IPs", "events": "Events"}
    if countries.empty:
        return pd.DataFrame(columns=list(cols.values()))
    return countries[list(cols)].rename(columns=cols).reset_index(drop=True)


def anomaly_table(
    ip_scores: pd.DataFrame,
    clusters: pd.DataFrame,
    anon: Callable[[str], str] | None = None,
    n: int = 15,
) -> pd.DataFrame:
    """Most anomalous attackers: IP, score, yes/no flag and campaign name."""
    cols = ["IP", "Anomaly score", "Flagged as anomaly", "Campaign"]
    if ip_scores.empty:
        return pd.DataFrame(columns=cols)
    labels = _campaign_labels(clusters)
    top = ip_scores.sort_values("anomaly_score", ascending=False).head(n)
    return pd.DataFrame(
        {
            "IP": top["ip"].map(anon) if anon is not None else top["ip"],
            "Anomaly score": top["anomaly_score"].round(2),
            "Flagged as anomaly": yes_no(top["is_anomaly"]),
            "Campaign": top["cluster_id"].map(lambda c: campaign_name(c, labels)),
        }
    ).reset_index(drop=True)


def findings_table(findings: pd.DataFrame, anon: Callable[[str], str] | None = None) -> pd.DataFrame:
    """Findings with analyst-facing column names (severity kept as a plain value for styling)."""
    cols = [
        "Severity",
        "Finding",
        "Technique",
        "Tactic",
        "Attacker IPs",
        "Confidence",
        "First seen",
        "Last seen",
        "Detector",
    ]
    if findings.empty:
        return pd.DataFrame(columns=cols)
    show = anon or (lambda ip: ip)

    def ips(values: list[str]) -> str:
        extra = f" +{len(values) - 3}" if len(values) > 3 else ""
        return ", ".join(show(ip) for ip in values[:3]) + extra

    return pd.DataFrame(
        {
            "Severity": findings["severity"].to_numpy(),
            "Finding": findings["title"].to_numpy(),
            "Technique": (findings["technique_id"] + " " + findings["technique_name"]).to_numpy(),
            "Tactic": findings["tactic"].to_numpy(),
            "Attacker IPs": findings["ips"].map(ips).to_numpy(),
            "Confidence": findings["confidence"].to_numpy(),
            "First seen": findings["first_seen"].to_numpy(),
            "Last seen": findings["last_seen"].to_numpy(),
            "Detector": findings["detector"].map({"rule": "Rule", "ml": "ML"}).fillna(findings["detector"]).to_numpy(),
        }
    )


def coverage_table(coverage: pd.DataFrame) -> pd.DataFrame:
    """ATT&CK coverage with readable headers."""
    cols = ["Tactic", "Technique", "Findings", "Attacker IPs", "Max severity"]
    if coverage.empty:
        return pd.DataFrame(columns=cols)
    return pd.DataFrame(
        {
            "Tactic": coverage["tactic"].to_numpy(),
            "Technique": (coverage["technique_id"] + " " + coverage["technique_name"]).to_numpy(),
            "Findings": coverage["findings"].to_numpy(),
            "Attacker IPs": coverage["ips"].to_numpy(),
            "Max severity": coverage["max_severity"].to_numpy(),
        }
    )


def kpis(summary: dict[str, Any], findings: pd.DataFrame, geo: pd.DataFrame) -> list[tuple[str, str, str]]:
    """Headline KPI cards: (label, value, context line)."""
    sev = severity_counts(findings)
    hosting = ""
    if not geo.empty and "is_hosting" in geo and geo["is_hosting"].notna().any():
        share = float(geo["is_hosting"].fillna(0).astype(bool).mean())
        hosting = f"{share:.0%} hosting / cloud"
    top_country = ""
    if not geo.empty and geo["country"].notna().any():
        top_country = str(geo.dropna(subset=["country"]).groupby("country")["events"].sum().idxmax())
    return [
        ("Events", f"{summary['events']:,}", f"{summary['connections']:,} connections"),
        ("Source IPs", f"{summary['ips']:,}", hosting or f"{summary['sessions']:,} attacker sessions"),
        ("Countries", f"{summary['countries']:,}", f"top: {top_country}" if top_country else "no GeoIP data"),
        ("Login attempts", f"{summary['auth']:,}", f"{summary['auth_ok']:,} reached the fake shell"),
        ("Shell commands", f"{summary['commands']:,}", f"{summary['http']:,} HTTP requests"),
        ("Findings", f"{len(findings):,}", f"{sev['critical']} critical · {sev['high']} high"),
    ]


def window_label(start: Any, end: Any) -> str:
    """Compact observation window, e.g. '1 Oct 2026 08:00 – 19:05 UTC'."""
    if start is None or end is None or pd.isna(start) or pd.isna(end):
        return "no data"
    s, e = pd.Timestamp(start), pd.Timestamp(end)
    if s.date() == e.date():
        return f"{s.day} {s:%b %Y %H:%M} – {e:%H:%M} UTC"
    if s.year == e.year:
        return f"{s.day} {s:%b} – {e.day} {e:%b %Y} UTC"
    return f"{s.day} {s:%b %Y} – {e.day} {e:%b %Y} UTC"

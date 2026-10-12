"""Behavioural feature engineering per source IP (aggregating per-session features).

All features are derived from *behaviour* (counts, diversity, timing), never
from the IP address or geography, so the models group attackers by what they
do rather than where they come from.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from honeyintel.engine.rules.recon import empty_connections

# name -> human description (used in explanations)
FEATURES: dict[str, str] = {
    "n_events": "events",
    "n_connections": "TCP connections",
    "n_sessions": "attacker sessions",
    "n_ports": "distinct ports touched",
    "n_sensors": "distinct services touched",
    "empty_connections": "connections without any login/request",
    "auth_attempts": "login attempts",
    "auth_success_rate": "login success rate",
    "n_usernames": "distinct usernames",
    "n_passwords": "distinct passwords",
    "pw_per_user": "passwords per username",
    "pw_user_ratio": "passwords / usernames ratio",
    "auth_rate_per_min": "login attempts per minute",
    "auth_gap_cv": "irregularity of login timing (CV)",
    "n_commands": "shell commands",
    "n_distinct_commands": "distinct shell commands",
    "command_diversity": "command diversity (distinct/total)",
    "cmd_gap_mean_s": "mean seconds between commands",
    "cmd_gap_cv": "irregularity of command timing (CV)",
    "n_urls": "distinct payload URLs",
    "n_http": "HTTP requests",
    "n_paths": "distinct HTTP paths",
    "http_error_ratio": "HTTP error ratio",
    "mean_session_s": "mean session duration (s)",
    "max_session_s": "longest session (s)",
    "active_hours": "active span (hours)",
}

# Count-like features are log-transformed before scaling.
LOG_FEATURES = {
    "n_events",
    "n_connections",
    "n_sessions",
    "empty_connections",
    "auth_attempts",
    "n_usernames",
    "n_passwords",
    "pw_per_user",
    "auth_rate_per_min",
    "n_commands",
    "n_distinct_commands",
    "cmd_gap_mean_s",
    "n_urls",
    "n_http",
    "n_paths",
    "mean_session_s",
    "max_session_s",
    "active_hours",
}


def _gap_stats(df: pd.DataFrame) -> pd.DataFrame:
    """Mean and coefficient of variation of inter-event gaps per IP (0 when < 3 events)."""
    if df.empty:
        return pd.DataFrame(columns=["mean", "cv"])
    d = df.sort_values(["src_ip", "ts"])
    gaps = d.groupby("src_ip")["ts"].diff().dt.total_seconds()
    d = d.assign(gap=gaps)
    stats = d.groupby("src_ip")["gap"].agg(["mean", "std", "count"])
    stats["cv"] = (stats["std"] / stats["mean"].replace(0, np.nan)).where(stats["count"] >= 2, 0.0)
    stats.loc[stats["count"] < 2, "mean"] = 0.0
    return stats[["mean", "cv"]].fillna(0.0)


def ip_features(events: pd.DataFrame) -> pd.DataFrame:
    """Return a feature matrix indexed by ``src_ip`` with the columns of :data:`FEATURES`."""
    if events.empty:
        return pd.DataFrame(columns=list(FEATURES))
    ev = events
    g = ev.groupby("src_ip")
    out = pd.DataFrame(index=sorted(ev["src_ip"].unique()))
    out["n_events"] = g.size()
    out["n_connections"] = g["session_id"].nunique()
    out["n_sessions"] = g["attacker_session"].nunique() if ev["attacker_session"].notna().any() else 1
    out["n_ports"] = g["dst_port"].nunique()
    out["n_sensors"] = g["sensor"].nunique()
    empty = empty_connections(ev)
    out["empty_connections"] = empty.groupby("src_ip").size() if not empty.empty else 0

    auth = ev[(ev["event_type"] == "auth.attempt") & (ev["auth_method"].fillna("password") != "publickey")]
    ag = auth.groupby("src_ip")
    out["auth_attempts"] = ag.size()
    out["auth_success_rate"] = ag["auth_success"].mean()
    out["n_usernames"] = ag["username"].nunique()
    out["n_passwords"] = ag["password"].nunique()
    pairs = (
        auth.assign(pair=auth["username"].fillna("") + "\x00" + auth["password"].fillna(""))
        .groupby("src_ip")["pair"]
        .nunique()
    )
    out["pw_per_user"] = pairs / out["n_usernames"].clip(lower=1)
    out["pw_user_ratio"] = out["n_passwords"] / out["n_usernames"].clip(lower=1)
    span_min = (ag["ts"].max() - ag["ts"].min()).dt.total_seconds() / 60
    out["auth_rate_per_min"] = out["auth_attempts"] / span_min.clip(lower=1)
    out["auth_gap_cv"] = _gap_stats(auth)["cv"]

    cmds = ev[ev["event_type"] == "shell.command"]
    cg = cmds.groupby("src_ip")
    out["n_commands"] = cg.size()
    out["n_distinct_commands"] = cg["command"].nunique()
    out["command_diversity"] = out["n_distinct_commands"] / out["n_commands"]
    cmd_gaps = _gap_stats(cmds)
    out["cmd_gap_mean_s"] = cmd_gaps["mean"]
    out["cmd_gap_cv"] = cmd_gaps["cv"]
    url_ev = ev[ev["url_list"].map(bool)]
    out["n_urls"] = (
        url_ev.groupby("src_ip")["url_list"].agg(lambda s: len({u for lst in s for u in lst}))
        if not url_ev.empty
        else 0
    )

    http = ev[ev["event_type"] == "http.request"]
    hg = http.groupby("src_ip")
    out["n_http"] = hg.size()
    out["n_paths"] = hg["http_path"].nunique()
    out["http_error_ratio"] = hg["http_status"].agg(lambda s: float((s.fillna(0) >= 400).mean()))

    if ev["attacker_session"].notna().any():
        sess = ev.groupby(["src_ip", "attacker_session"])["ts"].agg(lambda s: (s.max() - s.min()).total_seconds())
        out["mean_session_s"] = sess.groupby(level=0).mean()
        out["max_session_s"] = sess.groupby(level=0).max()
    else:
        dur = (g["ts"].max() - g["ts"].min()).dt.total_seconds()
        out["mean_session_s"] = dur
        out["max_session_s"] = dur
    out["active_hours"] = (g["ts"].max() - g["ts"].min()).dt.total_seconds() / 3600
    out = out.reindex(columns=list(FEATURES))
    return out.apply(pd.to_numeric, errors="coerce").fillna(0.0).astype(float)


def transform(features: pd.DataFrame) -> np.ndarray:
    """log1p count features; returns an unscaled numpy matrix."""
    x = features.copy()
    for col in x.columns:
        if col in LOG_FEATURES:
            x[col] = np.log1p(x[col].clip(lower=0))
    return x.to_numpy(dtype=float)


def robust_z(features: pd.DataFrame) -> pd.DataFrame:
    """Robust z-scores ((x - median) / IQR) on the transformed scale, for explanations."""
    x = pd.DataFrame(transform(features), index=features.index, columns=features.columns)
    med = x.median()
    iqr = (x.quantile(0.75) - x.quantile(0.25)).replace(0, np.nan)
    fallback = x.std(ddof=0).replace(0, np.nan)
    scale = iqr.fillna(fallback).fillna(1.0)
    return (x - med) / scale

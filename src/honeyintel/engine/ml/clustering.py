"""Behavioural clustering of attackers into campaigns (HDBSCAN or DBSCAN).

Density-based clustering suits this data: the number of campaigns is unknown,
clusters have very different sizes (thousands of identical brute-force bots vs
a handful of hands-on intruders) and many attackers are one-offs that should
be left as noise rather than forced into a group.

Every cluster gets an automatic archetype label (from its median behaviour),
its most distinctive features and the rule findings its members share.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.cluster import DBSCAN, HDBSCAN
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler

from honeyintel.config import MLConfig
from honeyintel.engine.ml.features import FEATURES, robust_z, transform

NOISE = -1


@dataclass
class Cluster:
    """A behavioural campaign."""

    cluster_id: int
    label: str
    description: str
    members: list[str]
    profile: dict[str, float] = field(default_factory=dict)


@dataclass
class ClusteringResult:
    labels: pd.Series
    coords: pd.DataFrame
    clusters: list[Cluster]


def archetype(profile: pd.Series) -> str:
    """Name a cluster from its median (raw) feature values."""
    p = profile
    if p["n_commands"] >= 3 and p["mean_session_s"] >= 120 and p["cmd_gap_cv"] >= 0.5:
        return "Interactive operators (human-like shell sessions)"
    if p["n_urls"] >= 1 and p["n_commands"] >= 1:
        return "Malware droppers (download-and-execute bots)"
    if p["n_commands"] >= 1:
        return "Post-login bots (scripted shell commands)"
    if p["n_http"] >= 1 and p["n_paths"] >= 10:
        return "Web content / wordlist scanners"
    if p["n_http"] >= 1 and p["n_urls"] >= 1:
        return "Web exploit bots (dropper payloads)"
    if p["n_http"] >= 1:
        return "Web probes"
    if p["auth_attempts"] >= 8:
        if p["n_usernames"] >= 8 and p["pw_user_ratio"] <= 0.34:
            return "Password sprayers"
        if p["n_usernames"] >= 8 and p["pw_per_user"] <= 2:
            return "Credential stuffers"
        return "SSH/Telnet brute-forcers"
    if p["n_ports"] >= 2 or p["empty_connections"] >= 2:
        return "Port / banner scanners"
    if p["auth_attempts"] >= 1:
        return "Low-volume login probes"
    return "Connection-only probes"


def _cluster(x: np.ndarray, cfg: MLConfig) -> np.ndarray:
    if cfg.clustering == "dbscan":
        return DBSCAN(eps=cfg.dbscan_eps, min_samples=cfg.min_cluster_size).fit_predict(x)
    return HDBSCAN(min_cluster_size=cfg.min_cluster_size, copy=True).fit_predict(x)


def cluster_attackers(
    features: pd.DataFrame, cfg: MLConfig, rule_hits: dict[str, list[str]] | None = None
) -> ClusteringResult:
    """Cluster IPs by behaviour and describe each cluster.

    Args:
        features: output of :func:`honeyintel.engine.ml.features.ip_features`.
        cfg: ML configuration.
        rule_hits: optional ``ip -> [rule titles]`` used to describe clusters.

    Raises:
        ValueError: if fewer than ``cfg.min_samples`` IPs are available.
    """
    if len(features) < cfg.min_samples:
        raise ValueError(f"need at least {cfg.min_samples} IPs for clustering, got {len(features)}")
    x = StandardScaler().fit_transform(transform(features))
    labels = pd.Series(_cluster(x, cfg), index=features.index)
    pts = PCA(n_components=2, random_state=cfg.random_state).fit_transform(x)
    coords = pd.DataFrame(pts, index=features.index, columns=["x", "y"])
    z = robust_z(features)
    clusters: list[Cluster] = []
    for cid in sorted(c for c in labels.unique() if c != NOISE):
        members = labels[labels == cid].index.tolist()
        profile = features.loc[members].median()
        label = archetype(profile)
        distinctive = z.loc[members].median().abs().sort_values(ascending=False).head(3)
        traits = ", ".join(
            f"{FEATURES[f]} {'high' if z.loc[members, f].median() > 0 else 'low'} (median {profile[f]:g})"
            for f in distinctive.index
            if distinctive[f] > 0.5
        )
        common = ""
        if rule_hits:
            counter: Counter[str] = Counter(t for ip in members for t in set(rule_hits.get(ip, [])))
            top = [f"{t} ({n / len(members):.0%})" for t, n in counter.most_common(3)]
            common = f" Shared findings: {', '.join(top)}." if top else " No rule findings in common."
        description = (
            f"{len(members)} IPs behaving as {label.lower()}: about {profile['auth_attempts']:g} login attempts, "
            f"{profile['n_commands']:g} shell commands and {profile['n_http']:g} HTTP requests per IP (medians)."
            + (f" Distinctive traits: {traits}." if traits else "")
            + common
        )
        clusters.append(
            Cluster(
                cluster_id=int(cid),
                label=label,
                description=description,
                members=members,
                profile={k: round(float(v), 3) for k, v in profile.items()},
            )
        )
    return ClusteringResult(labels=labels, coords=coords, clusters=clusters)

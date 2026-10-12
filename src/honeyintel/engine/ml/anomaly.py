"""Isolation Forest over per-IP behaviour, with human-readable explanations.

Isolation Forest isolates points with random axis-aligned splits; points that
are isolated in few splits are unusual. It needs no labels, copes with mixed
feature scales after standardisation, and its output (a ranking) is exactly
what an analyst wants: "show me the attackers that behave unlike the
background noise of internet-wide bots".
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from honeyintel.config import MLConfig
from honeyintel.engine.ml.features import FEATURES, robust_z, transform


@dataclass
class AnomalyResult:
    """Per-IP anomaly scores (0..1, higher = more unusual) and flags."""

    scores: pd.Series
    flags: pd.Series
    zscores: pd.DataFrame


def score_anomalies(features: pd.DataFrame, cfg: MLConfig) -> AnomalyResult:
    """Fit an Isolation Forest and score every IP.

    Raises:
        ValueError: if fewer than ``cfg.min_samples`` IPs are available.
    """
    if len(features) < cfg.min_samples:
        raise ValueError(f"need at least {cfg.min_samples} IPs for anomaly detection, got {len(features)}")
    x = StandardScaler().fit_transform(transform(features))
    model = IsolationForest(
        n_estimators=cfg.n_estimators,
        contamination=cfg.contamination,
        random_state=cfg.random_state,
    )
    model.fit(x)
    raw = -model.score_samples(x)  # higher = more anomalous
    lo, hi = float(raw.min()), float(raw.max())
    norm = (raw - lo) / (hi - lo) if hi > lo else np.zeros_like(raw)
    flags = model.predict(x) == -1
    return AnomalyResult(
        scores=pd.Series(norm, index=features.index),
        flags=pd.Series(flags, index=features.index),
        zscores=robust_z(features),
    )


def explain(ip: str, features: pd.DataFrame, zscores: pd.DataFrame, top: int = 3) -> list[dict[str, float | str]]:
    """The ``top`` features in which ``ip`` deviates most from the median attacker."""
    z = zscores.loc[ip].abs().sort_values(ascending=False)
    medians = features.median()
    out: list[dict[str, float | str]] = []
    for name in z.index[:top]:
        if z[name] == 0:
            break
        out.append(
            {
                "feature": name,
                "label": FEATURES[name],
                "value": round(float(features.at[ip, name]), 3),
                "median": round(float(medians[name]), 3),
                "z": round(float(zscores.at[ip, name]), 2),
            }
        )
    return out


def describe_deviation(items: list[dict[str, float | str]]) -> str:
    """Render :func:`explain` output as a sentence fragment."""
    parts = []
    for it in items:
        direction = "far above" if float(it["z"]) > 0 else "far below"
        parts.append(f"{it['label']} = {it['value']:g} ({direction} the typical {it['median']:g})")
    return "; ".join(parts)

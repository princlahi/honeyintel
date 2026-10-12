"""Detection orchestrator: sessions -> enrichment -> rules -> ML -> persistence -> indicators."""

from __future__ import annotations

import json
import time
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

import pandas as pd
from sqlalchemy import delete
from sqlalchemy.engine import Engine

from honeyintel.config import AppConfig, MLConfig
from honeyintel.engine.context import DetectionContext
from honeyintel.engine.db import ClusterRow, DetectionRunRow, FindingRow, IndicatorRow, IPScoreRow, init_db, with_retry
from honeyintel.engine.enrich import enrich_all
from honeyintel.engine.findings import Finding, Severity, evidence_of, span
from honeyintel.engine.indicators import extract_indicators
from honeyintel.engine.ml.anomaly import AnomalyResult, describe_deviation, explain, score_anomalies
from honeyintel.engine.ml.clustering import ClusteringResult, cluster_attackers
from honeyintel.engine.ml.features import ip_features
from honeyintel.engine.rules import all_rules
from honeyintel.engine.sessions import build_sessions
from honeyintel.logutil import get_logger

log = get_logger(__name__)


@dataclass
class DetectionSummary:
    """What a detection run produced."""

    n_events: int = 0
    n_ips: int = 0
    n_findings: int = 0
    n_clusters: int = 0
    n_anomalies: int = 0
    n_indicators: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    by_category: dict[str, int] = field(default_factory=dict)
    rule_errors: list[str] = field(default_factory=list)
    ml_note: str = ""
    elapsed_s: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _fallback_technique(row: pd.Series) -> str:
    """Map an anomaly with no rule findings to the behaviour class that dominates it."""
    if row["n_commands"] > 0:
        return "T1059.004"
    if row["auth_attempts"] > 0:
        return "T1110"
    if row["n_http"] > 0:
        return "T1595"
    return "T1595.001"


def run_rules(ctx: DetectionContext) -> tuple[list[Finding], list[str]]:
    """Run every rule; a failing rule is logged and skipped, never fatal."""
    findings: list[Finding] = []
    errors: list[str] = []
    for rule in all_rules():
        try:
            findings.extend(rule.run(ctx))
        except Exception as exc:
            errors.append(f"{rule.rule_id}: {exc}")
            log.exception("rule failed", extra={"rule": rule.rule_id})
    unique: dict[str, Finding] = {}
    for f in findings:
        unique.setdefault(f.uid, f)
    return list(unique.values()), errors


def anomaly_findings(
    ctx: DetectionContext, features: pd.DataFrame, result: AnomalyResult, rule_findings: list[Finding]
) -> list[Finding]:
    """Turn Isolation Forest flags into explained findings."""
    by_ip: dict[str, list[Finding]] = {}
    for f in rule_findings:
        for ip in f.ips[:1]:
            by_ip.setdefault(ip, []).append(f)
    out = []
    flagged = result.flags[result.flags].index
    for ip in flagged:
        score = float(result.scores[ip])
        items = explain(ip, features, result.zscores)
        related = sorted(by_ip.get(ip, []), key=lambda f: (-int(f.severity), f.rule_id))
        technique_id = related[0].technique_id if related else _fallback_technique(features.loc[ip])
        ev = ctx.events[ctx.events["src_ip"] == ip]
        first, last = span(ev)
        context = (
            f" Rule findings for this IP: {', '.join(sorted({f.title for f in related})[:4])}."
            if related
            else " No rule matched this IP, so the anomaly may reveal behaviour the rules do not cover yet."
        )
        out.append(
            Finding(
                rule_id="ML_ANOMALY",
                title="Behavioural anomaly (Isolation Forest)",
                category="anomalous",
                severity=Severity.HIGH
                if related and max(int(f.severity) for f in related) >= 4 and score > 0.8
                else Severity.MEDIUM,
                confidence=0.5 + 0.5 * score,
                technique_id=technique_id,
                ips=[ip],
                explanation=(
                    f"The Isolation Forest placed {ip} among the most unusual attackers (anomaly score {score:.2f}). "
                    f"It differs most from the typical attacker in: {describe_deviation(items)}." + context
                ),
                evidence=evidence_of(ev),
                evidence_count=len(ev),
                first_seen=first,
                last_seen=last,
                detector="ml",
                details={"anomaly_score": round(score, 4), "top_features": items},
            )
        )
    return out


def run_ml(
    ctx: DetectionContext, cfg: MLConfig, rule_findings: list[Finding]
) -> tuple[pd.DataFrame, AnomalyResult | None, ClusteringResult | None, list[Finding], str]:
    """Feature engineering + anomaly detection + clustering (each step degrades independently)."""
    features = ip_features(ctx.events)
    notes: list[str] = []
    anomaly = clustering = None
    findings: list[Finding] = []
    try:
        anomaly = score_anomalies(features, cfg)
        findings = anomaly_findings(ctx, features, anomaly, rule_findings)
    except ValueError as exc:
        notes.append(f"anomaly detection skipped: {exc}")
    rule_hits: dict[str, list[str]] = {}
    for f in rule_findings:
        for ip in f.ips:
            rule_hits.setdefault(ip, []).append(f.title)
    try:
        clustering = cluster_attackers(features, cfg, rule_hits)
    except ValueError as exc:
        notes.append(f"clustering skipped: {exc}")
    return features, anomaly, clustering, findings, "; ".join(notes)


def _persist(
    engine: Engine,
    cfg: AppConfig,
    findings: list[Finding],
    features: pd.DataFrame | None,
    anomaly: AnomalyResult | None,
    clustering: ClusteringResult | None,
    indicators: list[dict[str, Any]],
) -> None:
    now = datetime.now(UTC).replace(tzinfo=None)
    finding_rows = [f.to_row(now) for f in findings]
    cluster_rows = [
        {
            "cluster_id": c.cluster_id,
            "label": c.label,
            "description": c.description,
            "n_members": len(c.members),
            "members": json.dumps(c.members),
            "profile": json.dumps(c.profile),
        }
        for c in (clustering.clusters if clustering else [])
    ]
    score_rows = []
    if features is not None and not features.empty and (anomaly is not None or clustering is not None):
        for ip in features.index:
            score_rows.append(
                {
                    "ip": ip,
                    "anomaly_score": float(anomaly.scores[ip]) if anomaly else 0.0,
                    "is_anomaly": bool(anomaly.flags[ip]) if anomaly else False,
                    "cluster_id": int(clustering.labels[ip]) if clustering else -1,
                    "x": float(clustering.coords.at[ip, "x"]) if clustering else 0.0,
                    "y": float(clustering.coords.at[ip, "y"]) if clustering else 0.0,
                    "features": json.dumps({k: round(float(v), 4) for k, v in features.loc[ip].items()}),
                }
            )

    def write() -> None:
        with engine.begin() as conn:
            for table in (FindingRow, ClusterRow, IPScoreRow, IndicatorRow):
                conn.execute(delete(table))
            for rows, table in (
                (finding_rows, FindingRow),
                (cluster_rows, ClusterRow),
                (score_rows, IPScoreRow),
                (indicators, IndicatorRow),
            ):
                for start in range(0, len(rows), 2000):
                    conn.execute(table.__table__.insert(), rows[start : start + 2000])

    with_retry(write, cfg.engine.lock_retries, cfg.engine.lock_base_delay_s)


def run_detection(
    engine: Engine,
    cfg: AppConfig,
    since: datetime | None = None,
    until: datetime | None = None,
    use_ml: bool = True,
) -> DetectionSummary:
    """Run the full detection pipeline and replace stored findings/campaigns/indicators."""
    started = time.monotonic()
    started_at = datetime.now(UTC).replace(tzinfo=None)
    init_db(engine)
    build_sessions(engine, cfg.engine.session_gap_minutes, cfg.engine.lock_retries)
    enrich_all(engine, cfg)
    rules_cfg = cfg.engine.rules
    if rules_cfg.extra_fingerprints_file:
        rules_cfg = replace(rules_cfg, extra_fingerprints_file=str(cfg.resolve(rules_cfg.extra_fingerprints_file)))
    ctx = DetectionContext.load(engine, rules_cfg, since, until)
    summary = DetectionSummary(n_events=len(ctx.events), n_ips=len(ctx.ips))
    findings, summary.rule_errors = run_rules(ctx)
    features = anomaly = clustering = None
    if use_ml and cfg.engine.ml.enabled and not ctx.events.empty:
        features, anomaly, clustering, ml_found, summary.ml_note = run_ml(ctx, cfg.engine.ml, findings)
        findings.extend(ml_found)
        summary.n_anomalies = len(ml_found)
    elif not use_ml or not cfg.engine.ml.enabled:
        summary.ml_note = "ML disabled"
    indicators = extract_indicators(ctx.events, findings)
    _persist(engine, cfg, findings, features, anomaly, clustering, [i.to_row() for i in indicators])
    summary.n_findings = len(findings)
    summary.n_clusters = len(clustering.clusters) if clustering else 0
    summary.n_indicators = len(indicators)
    summary.by_severity = dict(Counter(f.severity.label for f in findings))
    summary.by_category = dict(Counter(f.category for f in findings))
    summary.elapsed_s = round(time.monotonic() - started, 2)

    def record() -> None:
        with engine.begin() as conn:
            conn.execute(
                DetectionRunRow.__table__.insert(),
                {
                    "started_at": started_at,
                    "finished_at": datetime.now(UTC).replace(tzinfo=None),
                    "n_events": summary.n_events,
                    "n_ips": summary.n_ips,
                    "n_findings": summary.n_findings,
                    "n_clusters": summary.n_clusters,
                    "notes": summary.ml_note,
                },
            )

    with_retry(record, cfg.engine.lock_retries)
    log.info("detection finished", extra={k: v for k, v in summary.as_dict().items() if k != "rule_errors"})
    return summary

"""End-to-end: ingest -> sessions -> enrichment -> rules -> ML -> persistence."""

from __future__ import annotations

import json

import pandas as pd
from sqlalchemy import text

from honeyintel.reporting import stats


def _findings(engine):  # type: ignore[no-untyped-def]
    return stats.findings(engine)


def _ips_for(findings: pd.DataFrame, category: str) -> set[str]:
    sub = findings[findings["category"] == category]
    return {ip for lst in sub["ips"] for ip in lst}


def test_pipeline_produces_expected_categories(loaded, dataset) -> None:  # type: ignore[no-untyped-def]
    engine, summary = loaded
    _, labels = dataset
    assert summary.n_events > 300
    assert summary.n_findings > 0
    assert not summary.rule_errors
    f = _findings(engine)
    for category in (
        "bruteforce",
        "password_spraying",
        "credential_stuffing",
        "recon",
        "honeytoken",
        "discovery",
        "proxy_abuse",
    ):
        expected = {ip for ip, cats in labels.items() if category in cats}
        assert expected <= _ips_for(f, category), category


def test_noise_ips_have_no_rule_findings(loaded, dataset) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    _, labels = dataset
    f = _findings(engine)
    rule_ips = {ip for lst in f[f["detector"] == "rule"]["ips"] for ip in lst}
    noise = {ip for ip, cats in labels.items() if not cats}
    assert not (noise & rule_ips)


def test_every_finding_is_complete(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    f = _findings(engine)
    for _, row in f.iterrows():
        assert row["technique_id"].startswith("T")
        assert row["technique_name"]
        assert row["severity"] in {"info", "low", "medium", "high", "critical"}
        assert 0.0 <= row["confidence"] <= 1.0
        assert row["ips"]
        assert len(row["explanation"]) > 40
        assert row["evidence"]
        assert row["evidence_count"] >= len(row["evidence"])


def test_evidence_ids_exist(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    f = _findings(engine)
    ids = {e for lst in f["evidence"] for e in lst}
    with engine.connect() as conn:
        found = {r[0] for r in conn.execute(text("SELECT event_id FROM events"))}
    assert ids <= found


def test_sessions_and_ml_outputs(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, summary = loaded
    with engine.connect() as conn:
        n_sessions = conn.execute(text("SELECT COUNT(*) FROM attacker_sessions")).scalar_one()
        missing = conn.execute(text("SELECT COUNT(*) FROM events WHERE attacker_session IS NULL")).scalar_one()
        scores = conn.execute(text("SELECT COUNT(*) FROM ip_scores")).scalar_one()
    assert n_sessions > 0
    assert missing == 0
    assert scores == summary.n_ips
    assert summary.n_clusters >= 1
    camp = stats.campaigns(engine)
    assert all(c for c in camp["clusters"]["description"])


def test_indicators_extracted(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, summary = loaded
    ind = stats.indicators(engine)
    kinds = set(ind["kind"])
    assert {"ipv4", "credential", "hassh"} <= kinds
    assert summary.n_indicators == len(ind)
    ip_row = ind[ind["value"] == "192.0.2.10"].iloc[0]
    assert "T1110.001" in json.loads(ip_row["context"])["techniques"]


def test_detection_is_idempotent(loaded, cfg) -> None:  # type: ignore[no-untyped-def]
    from honeyintel.engine.detect import run_detection

    engine, first = loaded
    uids1 = set(_findings(engine)["finding_uid"])
    second = run_detection(engine, cfg)
    uids2 = set(_findings(engine)["finding_uid"])
    assert first.n_findings == second.n_findings
    assert uids1 == uids2


def test_detection_without_ml(loaded, cfg) -> None:  # type: ignore[no-untyped-def]
    from honeyintel.engine.detect import run_detection

    engine, _ = loaded
    s = run_detection(engine, cfg, use_ml=False)
    assert s.ml_note == "ML disabled"
    assert "anomalous" not in set(_findings(engine)["category"])

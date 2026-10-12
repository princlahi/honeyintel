"""Indicators (CSV / STIX 2.1), reports, anonymisation, stats, dashboard data and evaluation."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime
from pathlib import Path

import pandas as pd
import pytest

from honeyintel.dashboard import data as dd
from honeyintel.engine.indicators import (
    Indicator,
    mask_password,
    prepare_for_export,
    stix_id,
    stix_pattern,
    to_csv,
    to_stix_bundle,
)
from honeyintel.evaluate import CategoryMetrics, evaluate, load_labels, run_evaluation, to_markdown
from honeyintel.reporting import stats
from honeyintel.reporting.anonymize import anonymize_text, hash_ip, make_anonymizer, mask_ip
from honeyintel.reporting.charts import columns_svg, hbar_svg
from honeyintel.reporting.report import build_report_data, generate_report, recommendations

STIX_ID = re.compile(r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
STIX_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def stored_indicators(engine) -> list[Indicator]:  # type: ignore[no-untyped-def]
    return [Indicator.from_row(r) for r in stats.indicators(engine).to_dict(orient="records")]


# --------------------------------------------------------------------------- anonymisation


def test_mask_and_hash() -> None:
    assert mask_ip("203.0.113.77") == "203.0.113.x"
    assert mask_ip("2001:db8:1:2::5") == "2001:db8:1::x"
    assert mask_ip("not-an-ip") == "not-an-ip"
    assert hash_ip("192.0.2.1", "s") == hash_ip("192.0.2.1", "s") != hash_ip("192.0.2.1", "t")
    anon = make_anonymizer("hash", "salt")
    assert anon("192.0.2.1").startswith("ip-") and anon("hostname") == "hostname"
    text = "from 192.0.2.5 and 2001:db8::7 via 999.1.1.1 at 10:20:30"
    assert anonymize_text(text, mask_ip) == "from 192.0.2.x and 2001:db8:0::x via 999.1.1.1 at 10:20:30"
    assert anonymize_text("", mask_ip) == ""
    assert mask_password("hunter2") == "h*****2" and mask_password("ab") == "**"


# --------------------------------------------------------------------------- indicators


def test_csv_export(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    items = stored_indicators(engine)
    rows = list(csv.DictReader(io.StringIO(to_csv(items))))
    assert {r["kind"] for r in rows} >= {"ipv4", "credential", "hassh"}
    assert all(STIX_TS.match(r["first_seen"]) for r in rows)
    no_creds = prepare_for_export(items, include_credentials=False, anon_ip=None)
    assert all(i.kind != "credential" for i in no_creds)


def test_anonymised_export_masks_and_merges(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    items = prepare_for_export(stored_indicators(engine), include_credentials=True, anon_ip=mask_ip)
    ips = [i.value for i in items if i.kind == "ipv4"]
    assert all(v.endswith(".x") for v in ips) and len(ips) == len(set(ips))
    creds = [i for i in items if i.kind == "credential"]
    assert all("*" in i.context["password"] or len(i.context["password"]) <= 2 for i in creds)
    assert all(s.endswith(".x") for i in items for s in i.sources)


def test_stix_bundle_structure(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    items = prepare_for_export(stored_indicators(engine), include_credentials=False, anon_ip=None)
    bundle = to_stix_bundle(items, "Unit Test Org", now=datetime(2026, 10, 12, 12, 0, 0))
    assert bundle["type"] == "bundle" and STIX_ID.match(bundle["id"])
    objects = bundle["objects"]
    ids = {o["id"] for o in objects}
    assert len(ids) == len(objects)
    types = {o["type"] for o in objects}
    assert {"identity", "indicator", "attack-pattern", "relationship", "report"} <= types
    for o in objects:
        assert STIX_ID.match(o["id"]) and o["spec_version"] == "2.1"
        assert STIX_TS.match(o["created"]) and STIX_TS.match(o["modified"])
        if o["type"] == "indicator":
            assert o["pattern_type"] == "stix" and o["pattern"].startswith("[") and STIX_TS.match(o["valid_from"])
            assert 0 <= o["confidence"] <= 100
        if o["type"] == "relationship":
            assert o["source_ref"] in ids and o["target_ref"] in ids
        if o["type"] == "attack-pattern":
            assert o["external_references"][0]["source_name"] == "mitre-attack"
    report = next(o for o in objects if o["type"] == "report")
    assert set(report["object_refs"]) <= ids
    research = next(o for o in objects if o["type"] == "indicator" and "198.51.100.60" in o["pattern"])
    assert research["indicator_types"] == ["anomalous-activity"]
    assert stix_id("indicator", "x") == stix_id("indicator", "x")


def test_stix_patterns_escape_and_skip_invalid() -> None:
    def ind(kind: str, value: str, **ctx: str) -> Indicator:
        return Indicator(kind, value, datetime(2026, 1, 1), datetime(2026, 1, 1), 1, [], 1, dict(ctx))

    assert stix_pattern(ind("url", "http://example.com/a'b\\c")) == "[url:value = 'http://example.com/a\\'b\\\\c']"
    assert stix_pattern(ind("ipv4", "192.0.2.x")) is None
    assert stix_pattern(ind("ipv6", "2001:db8::1")) == "[ipv6-addr:value = '2001:db8::1']"
    assert stix_pattern(ind("sha256", "a" * 64)).startswith("[file:hashes.'SHA-256'")
    assert "user-account:credential = 'pw'" in stix_pattern(ind("credential", "u:pw", username="u", password="pw"))
    assert stix_pattern(ind("hassh", "abc")) is None
    empty = to_stix_bundle([], "Org")
    assert [o["type"] for o in empty["objects"]] == ["identity", "report"]


# --------------------------------------------------------------------------- reports


def test_report_html_and_markdown(loaded, cfg, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    paths = generate_report(engine, cfg, out_dir=tmp_path / "r")
    html = next(p for p in paths if p.suffix == ".html").read_text(encoding="utf-8")
    md = next(p for p in paths if p.suffix == ".md").read_text(encoding="utf-8")
    for section in (
        "Executive summary",
        "Key statistics",
        "Notable attackers",
        "MITRE ATT&amp;CK coverage",
        "Recommendations for defenders",
    ):
        assert section in html
    for section in (
        "## Executive summary",
        "## MITRE ATT&CK coverage",
        "## Recommendations for defenders",
        "## Campaigns",
    ):
        assert section in md
    assert "<script" not in html and "http://" not in html.split("<style>")[0]
    assert "T1110.001" in html and "192.0.2.10" in html
    assert "<svg" in html
    assert "confidential" in md


def test_report_anonymised(loaded, cfg, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    paths = generate_report(engine, cfg, formats=("html",), anonymize=True, out_dir=tmp_path / "a")
    html = paths[0].read_text(encoding="utf-8")
    assert paths[0].name.endswith("-anon.html")
    assert "192.0.2.10" not in html and "192.0.2.x" in html
    assert "anonymised" in html
    with pytest.raises(ValueError):
        generate_report(engine, cfg, formats=("pdf",), out_dir=tmp_path / "b")


def test_report_data_time_range_and_summary(loaded, cfg) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    data = build_report_data(engine, cfg, datetime(2026, 10, 1, 8), datetime(2026, 10, 1, 9), anonymize=False)
    assert 0 < data["summary"]["ips"] < 12
    assert any("Between" in p for p in data["executive_summary"])
    empty = build_report_data(engine, cfg, datetime(2030, 1, 1), datetime(2030, 1, 2))
    assert empty["executive_summary"] == ["No honeypot activity was recorded in the selected period."]
    recs = recommendations({"T1110.001", "T1595.001", "T1552.001"})
    assert [r["title"] for r in recs][:2] == ["Eliminate password-based remote login", "Shrink the exposed surface"]


def test_charts() -> None:
    svg = hbar_svg(["a" * 40, "<b>"], [10, 5])
    assert svg.startswith("<svg") and "&lt;b&gt;" in svg and "…" in svg
    assert "No data" in hbar_svg([], [])
    col = columns_svg([datetime(2026, 1, 1), datetime(2026, 1, 2)], [3, 0])
    assert col.count("<rect") == 2
    assert "No data" in columns_svg([], [])


# --------------------------------------------------------------------------- stats & dashboard data


def test_stats_queries(loaded, dataset) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    s = stats.summary(engine)
    assert s["ips"] == len(dataset[1]) and s["auth"] > 100 and s["sensors"]["ssh"] > 0
    assert stats.top_values(engine, "username", "auth.attempt", n=3)["value"].iloc[0] == "root"
    with pytest.raises(ValueError):
        stats.top_values(engine, "payload", "auth.attempt")
    assert not stats.top_credentials(engine).empty
    assert set(stats.top_ports(engine)["port"]) >= {22, 23, 80}
    tl = stats.timeline(engine, freq="D")
    assert tl["count"].sum() == s["events"]
    geo = stats.geo(engine)
    assert stats.country_counts(geo)["country"].iloc[0] == "Private/Reserved"
    assert stats.asn_counts(geo).empty
    cov = stats.technique_coverage(stats.findings(engine))
    assert cov.iloc[0]["tactic"] == "Reconnaissance"
    notable = stats.notable_attackers(engine, n=5)
    assert len(notable) == 5 and "critical" in set(notable["max_severity"])
    prof = stats.ip_profile(engine, "192.0.2.10")
    assert prof["counts"]["auth.attempt"] == 15 and "anomaly_score" in prof["score"]
    assert len(stats.ip_events(engine, "192.0.2.10")) == prof["counts"]["auth.attempt"] + 12
    assert stats.data_bounds(engine)[0] is not None
    assert stats.country_counts(pd.DataFrame()).empty and stats.asn_counts(pd.DataFrame()).empty
    assert stats.technique_coverage(pd.DataFrame()).empty


def test_dashboard_data(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    findings = stats.findings(engine)
    matrix = dd.heatmap_matrix(findings)
    assert next(iter(matrix.index)) == "Reconnaissance" and matrix.to_numpy().sum() > 0
    assert len(dd.filter_findings(findings, severities=["critical"])) == 1
    assert dd.filter_findings(findings, ip_query="203.0.113.30")["category"].tolist()[0] in {
        "proxy_abuse",
        "anomalous",
        "discovery",
    }
    assert (
        dd.filter_findings(findings, categories=["recon"], techniques=["T1595.001"], min_confidence=0.5)["category"]
        .eq("recon")
        .all()
    )
    counts = dd.severity_counts(findings)
    assert list(counts) == dd.SEVERITY_ORDER and counts["critical"] == 1
    replay = dd.replay(stats.ip_events(engine, "203.0.113.20"), mask_ip)
    assert replay["detail"].str.contains(r"\$ uname -a").any()
    assert replay["detail"].str.contains("ACCEPTED").any()
    camp = stats.campaigns(engine)
    pts = dd.cluster_points(camp["ips"], camp["clusters"])
    assert set(pts.columns) >= {"x", "y", "campaign"}
    assert dd.heatmap_matrix(pd.DataFrame()).empty and dd.replay(pd.DataFrame()).empty
    assert dd.cluster_points(pd.DataFrame(), pd.DataFrame()).empty
    assert dd.severity_counts(pd.DataFrame())["high"] == 0
    for et, payload in [
        ("client.kex", "{}"),
        ("payload.capture", '{"size": 3, "source": "x"}'),
        ("ssh.forward_request", '{"dest_host": "h", "dest_port": 1}'),
        ("sensor.ratelimit", '{"reason": "r"}'),
        ("protocol.error", '{"error": "e"}'),
        ("connection.close", "{}"),
        ("other", ""),
    ]:
        assert dd.event_summary({"event_type": et, "payload": payload})
    assert "public key" in dd.event_summary({"event_type": "auth.attempt", "auth_method": "publickey", "payload": "{}"})


# --------------------------------------------------------------------------- evaluation


def test_metrics_math() -> None:
    m = CategoryMetrics("x", support=4, tp=3, fp=1, fn=1, tn=5)
    assert (m.precision, m.recall, round(m.fpr, 3), m.f1) == (0.75, 0.75, 0.167, 0.75)
    zero = CategoryMetrics("z", 0, 0, 0, 0, 0)
    assert zero.precision == zero.recall == zero.fpr == zero.f1 == 0.0
    results = evaluate({"a": {"bf"}, "b": {"bf"}, "c": set()}, {"bf": {"a", "c"}}, {"a", "b", "c", "d"})
    (bf,) = results
    assert (bf.tp, bf.fp, bf.fn, bf.tn) == (1, 1, 1, 1)
    assert "real-world" in to_markdown(results, 4).lower() or "real internet" in to_markdown(results, 4)


def test_labels_formats(tmp_path: Path) -> None:
    j = tmp_path / "l.json"
    j.write_text(json.dumps({"ips": {"192.0.2.1": ["bruteforce"], "192.0.2.2": {"labels": ["recon"]}}}))
    assert load_labels(j) == {"192.0.2.1": {"bruteforce"}, "192.0.2.2": {"recon"}}
    c = tmp_path / "l.csv"
    c.write_text("ip,labels\n192.0.2.1,bruteforce;known_bot\n,ignored\n192.0.2.3,\n")
    assert load_labels(c) == {"192.0.2.1": {"bruteforce", "known_bot"}, "192.0.2.3": set()}
    for bad in ({"nope": 1}, {"ips": {"x": "notalist"}}):
        j.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            load_labels(j)


def test_run_evaluation_on_fixture(loaded, dataset, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    _, labels = dataset
    path = tmp_path / "labels.json"
    path.write_text(json.dumps({"ips": labels}))
    metrics, n = run_evaluation(engine, path)
    by_cat = {m.category: m for m in metrics}
    assert n == len(labels)
    for cat in ("bruteforce", "password_spraying", "credential_stuffing", "honeytoken", "discovery", "proxy_abuse"):
        assert by_cat[cat].recall == 1.0, cat
        assert by_cat[cat].precision == 1.0, cat


def test_dashboard_display_formatters(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    assert dd.yes_no(pd.Series([1, 0, True, False, None, float("nan")])).tolist() == [
        "yes",
        "no",
        "yes",
        "no",
        "no",
        "no",
    ]
    asns = pd.DataFrame(
        {
            "asn": [64512.0, 64600.0],
            "as_org": ["Example Cloud Hosting Ltd", "Demo Broadband"],
            "is_hosting": [1, 0],
            "ips": [3, 1],
            "events": [40, 2],
        }
    )
    table = dd.asn_table(asns)
    assert list(table.columns) == ["ASN", "Network", "Hosting / cloud", "IPs", "Events"]
    assert table["ASN"].tolist() == ["AS64512", "AS64600"] and table["Hosting / cloud"].tolist() == ["yes", "no"]
    assert dd.asn_table(pd.DataFrame()).columns.tolist()[2] == "Hosting / cloud"
    countries = stats.country_counts(stats.geo(engine))
    assert dd.country_table(countries).columns.tolist() == ["Country", "Code", "IPs", "Events"]
    assert dd.country_table(pd.DataFrame()).empty
    camp = stats.campaigns(engine)
    pts = dd.cluster_points(camp["ips"], camp["clusters"])
    assert set(pts["status"]) <= {"anomaly", "normal"} and "anomaly" in set(pts["status"])
    unclustered = pts["campaign"].eq("unclustered").tolist()
    assert unclustered == sorted(unclustered)  # 'unclustered' rows come last
    assert all(c == "unclustered" or c.startswith("#") for c in pts["campaign"])
    top = dd.anomaly_table(camp["ips"], camp["clusters"], mask_ip, n=5)
    assert top.columns.tolist() == ["IP", "Anomaly score", "Flagged as anomaly", "Campaign"]
    assert len(top) == 5 and set(top["Flagged as anomaly"]) <= {"yes", "no"}
    assert top["IP"].str.endswith(".x").all() and top["Anomaly score"].is_monotonic_decreasing
    assert "-1" not in set(top["Campaign"].astype(str))
    assert dd.anomaly_table(pd.DataFrame(), pd.DataFrame()).empty


def test_report_with_events_but_no_findings(tmp_path: Path) -> None:
    """Regression: a period with activity but zero findings must still render (pipeline auto-report)."""
    from honeyintel.engine.db import make_engine
    from honeyintel.engine.detect import run_detection
    from honeyintel.engine.ingest import ingest_logs
    from tests.conftest import BASE, Builder, make_cfg, write_jsonl

    cfg = make_cfg(tmp_path)
    b = Builder()
    b.logins("192.0.2.5", [("root", "123456")], BASE)
    write_jsonl(cfg.log_dir / "events.jsonl", b.events)
    engine = make_engine(cfg.db_path)
    ingest_logs(engine, cfg)
    assert run_detection(engine, cfg).n_findings == 0
    paths = generate_report(engine, cfg, out_dir=tmp_path / "r")
    html = next(p for p in paths if p.suffix == ".html").read_text(encoding="utf-8")
    assert "192.0.2.5" in html and "No findings in range." in html

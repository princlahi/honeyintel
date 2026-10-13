"""Sessions, enrichment fallbacks, individual rules, ML and ATT&CK catalogue."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pandas as pd
import pytest

from honeyintel.config import EnrichmentConfig, MLConfig, RulesConfig
from honeyintel.engine.attack import TECHNIQUES, tactic_rank, technique
from honeyintel.engine.context import DetectionContext
from honeyintel.engine.enrich import Enricher, StaticProvider, classify_hosting, reverse_dns
from honeyintel.engine.findings import Finding, Severity, evidence_of, ramp
from honeyintel.engine.ml.anomaly import describe_deviation, explain, score_anomalies
from honeyintel.engine.ml.clustering import archetype, cluster_attackers
from honeyintel.engine.ml.features import FEATURES, ip_features, robust_z
from honeyintel.engine.normalize import normalize_record
from honeyintel.engine.rules import all_rules
from honeyintel.engine.rules.credentials import (
    BruteForceRule,
    CredentialStuffingRule,
    DistributedSprayRule,
    HoneytokenReuseRule,
    PasswordSprayRule,
    classify,
    credential_stats,
)
from honeyintel.engine.rules.fingerprints import (
    HasshCampaignRule,
    KnownBotRule,
    MiraiWordlistRule,
    load_extra_fingerprints,
)
from honeyintel.engine.rules.recon import SensitiveFileProbeRule, ServiceScanRule, WebWordlistScanRule
from honeyintel.engine.rules.shell import (
    CryptominerRule,
    DefenseEvasionRule,
    DiscoveryRule,
    IngressToolTransferRule,
    PersistenceRule,
    ProxyAbuseRule,
    programs_of,
)
from honeyintel.engine.rules.web import WebExploitRule
from honeyintel.engine.sessions import assign_sessions, session_key, summarize_sessions
from tests.conftest import BASE, HONEYTOKEN, Builder, build_dataset


def ctx_from(builder_or_events, cfg: RulesConfig | None = None) -> DetectionContext:  # type: ignore[no-untyped-def]
    events = builder_or_events.events if isinstance(builder_or_events, Builder) else builder_or_events
    rows = [normalize_record(e) for e in events]
    df = pd.DataFrame(rows)
    df["attacker_session"] = assign_sessions(df, 30)
    return DetectionContext.from_events(df, cfg)


@pytest.fixture(scope="module")
def full_ctx() -> DetectionContext:
    events, _ = build_dataset()
    return ctx_from(events)


# --------------------------------------------------------------------------- sessions


def test_sessions_split_on_gap_and_are_stable() -> None:
    df = pd.DataFrame(
        {
            "src_ip": ["a", "a", "a", "b"],
            "ts": [BASE, BASE + timedelta(minutes=5), BASE + timedelta(hours=2), BASE],
        }
    )
    keys = assign_sessions(df, 30)
    assert keys[0] == keys[1] != keys[2]
    assert keys[3] not in (keys[0], keys[2])
    assert keys[0] == session_key("a", pd.Timestamp(BASE))
    assert assign_sessions(df.iloc[0:0], 30).empty


def test_summarize_sessions() -> None:
    b = Builder()
    b.logins("192.0.2.1", [("root", "a"), ("root", "b")], BASE, success_last=True)
    b.commands("192.0.2.1", ["uname -a"], BASE + timedelta(minutes=1))
    df = pd.DataFrame([normalize_record(e) for e in b.events])
    df["attacker_session"] = assign_sessions(df, 30)
    s = summarize_sessions(df).iloc[0]
    assert (s["n_auth"], s["n_auth_success"], s["n_commands"], s["n_passwords"]) == (2, 1, 1, 2)
    assert s["client_version"] == "SSH-2.0-OpenSSH_9.0"


# --------------------------------------------------------------------------- enrichment


def test_enrichment_without_any_database(tmp_path: Path) -> None:
    enricher = Enricher(EnrichmentConfig(geoip_dir=str(tmp_path / "none")), tmp_path)
    info = enricher.lookup("192.0.2.1")
    assert info.country == "Private/Reserved" and info.source == "none" and info.asn is None
    public = enricher.lookup("8.8.8.8")
    assert public.country is None and public.is_hosting is False
    assert enricher.lookup("not-an-ip").source == "none"
    enricher.close()


def test_enrichment_static_file_and_hosting(tmp_path: Path) -> None:
    geo = tmp_path / "geo.json"
    geo.write_text(
        json.dumps(
            {
                "_comment": "x",
                "192.0.2.5": {
                    "country_code": "NL",
                    "country": "Netherlands",
                    "asn": "14061",
                    "as_org": "DigitalOcean, LLC",
                    "latitude": 52.1,
                    "longitude": 5.3,
                },
            }
        )
    )
    enricher = Enricher(EnrichmentConfig(static_geo_file="geo.json"), tmp_path)
    info = enricher.lookup("192.0.2.5")
    assert (info.country_code, info.asn, info.is_hosting, info.hosting_provider, info.source) == (
        "NL",
        14061,
        True,
        "DigitalOcean",
        "static",
    )
    assert classify_hosting(64512, "Example Cloud Hosting Ltd") == (True, "Example Cloud Hosting Ltd")
    assert classify_hosting(64513, "Home Broadband") == (False, None)
    assert StaticProvider(tmp_path / "missing.json").data == {}
    (tmp_path / "bad.json").write_text("{nope")
    assert StaticProvider(tmp_path / "bad.json").data == {}


def test_reverse_dns_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(ip: str) -> None:
        raise OSError("no PTR")

    monkeypatch.setattr("socket.gethostbyaddr", boom)
    assert reverse_dns("192.0.2.1", 0.5) is None
    monkeypatch.setattr("socket.gethostbyaddr", lambda ip: ("host.example.net", [], [ip]))
    assert reverse_dns("192.0.2.1", 0.5) == "host.example.net"


def test_rdns_budget_used_only_when_enabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr("honeyintel.engine.enrich.reverse_dns", lambda ip, t: calls.append(ip) or "ptr.example.net")
    Enricher(EnrichmentConfig(), tmp_path).lookup("8.8.4.4")
    assert calls == []
    info = Enricher(EnrichmentConfig(rdns_enabled=True, rdns_max_lookups=1), tmp_path).lookup("8.8.4.4")
    assert info.rdns == "ptr.example.net" and calls == ["8.8.4.4"]


# --------------------------------------------------------------------------- credential rules


def test_classify_patterns() -> None:
    cfg = RulesConfig()
    row = {"usernames": 1, "passwords": 20, "pairs": 20, "attempts": 20, "pw_per_user": 20.0, "pw_user_ratio": 20.0}
    assert classify(pd.Series(row), cfg) == "guessing"
    row.update(usernames=20, passwords=1, pairs=20, pw_per_user=1.0, pw_user_ratio=0.05)
    assert classify(pd.Series(row), cfg) == "spraying"
    row.update(usernames=20, passwords=20, pairs=20, pw_per_user=1.0, pw_user_ratio=1.0)
    assert classify(pd.Series(row), cfg) == "stuffing"
    row.update(usernames=2, passwords=2, pairs=3, attempts=3, pw_per_user=1.5, pw_user_ratio=1.0)
    assert classify(pd.Series(row), cfg) is None
    assert credential_stats(pd.DataFrame()).empty


def test_credential_rules_on_dataset(full_ctx: DetectionContext) -> None:
    brute = BruteForceRule().run(full_ctx)
    assert {f.ips[0] for f in brute} == {f"192.0.2.{10 + i}" for i in range(8)}
    assert all(f.technique_id == "T1110.001" and "password guessing" in f.explanation for f in brute)
    spray = PasswordSprayRule().run(full_ctx)
    assert {f.ips[0] for f in spray} == {"192.0.2.40", "192.0.2.41", "192.0.2.42"}
    stuff = CredentialStuffingRule().run(full_ctx)
    assert {f.ips[0] for f in stuff} == {"192.0.2.50", "192.0.2.51", "192.0.2.52"}
    dist = DistributedSprayRule().run(full_ctx)
    assert len(dist) == 1 and set(dist[0].ips) == {"198.51.100.10", "198.51.100.11", "198.51.100.12"}
    honey = HoneytokenReuseRule().run(full_ctx)
    assert len(honey) == 1 and honey[0].severity == Severity.CRITICAL
    assert honey[0].ips == ["203.0.113.11", "203.0.113.10"]


def test_brute_force_success_raises_severity() -> None:
    b = Builder()
    b.logins("192.0.2.1", [("root", f"x{i}") for i in range(12)], BASE, success_last=True)
    (finding,) = BruteForceRule().run(ctx_from(b))
    assert finding.severity == Severity.HIGH and "accepted" in finding.explanation


def test_shared_password_across_bots_is_not_distributed_spray() -> None:
    b = Builder()
    for i in range(5):  # every bot tries the same accounts with many passwords
        b.logins(f"192.0.2.{i}", [(u, p) for u in ("root", "admin") for p in ("123456", "a", "b", "c")], BASE)
    assert DistributedSprayRule().run(ctx_from(b)) == []


# --------------------------------------------------------------------------- recon / web / shell / bots


def test_recon_rules(full_ctx: DetectionContext) -> None:
    scans = {f.ips[0] for f in ServiceScanRule().run(full_ctx)}
    assert {f"198.51.100.{30 + i}" for i in range(4)} <= scans
    lists = {f.ips[0] for f in WebWordlistScanRule().run(full_ctx)}
    assert lists == {"198.51.100.40", "198.51.100.41"}
    sens = SensitiveFileProbeRule().run(full_ctx)
    assert [f.ips[0] for f in sens] == ["203.0.113.10"] and sens[0].severity == Severity.MEDIUM


def test_discovery_and_proxy(full_ctx: DetectionContext) -> None:
    disc = DiscoveryRule().run(full_ctx)
    techniques = {f.technique_id for f in disc if f.ips[0] == "203.0.113.20"}
    assert {"T1082", "T1033", "T1057", "T1016", "T1083"} <= techniques
    proxy = ProxyAbuseRule().run(full_ctx)
    assert proxy[0].ips == ["203.0.113.30"] and "mail.example.com:25" in proxy[0].explanation


def test_content_rules_stay_quiet_on_benign_activity(full_ctx: DetectionContext) -> None:
    for rule in (
        WebExploitRule(),
        IngressToolTransferRule(),
        PersistenceRule(),
        CryptominerRule(),
        DefenseEvasionRule(),
        MiraiWordlistRule(),
    ):
        assert rule.run(full_ctx) == [], rule.rule_id


def test_known_bot_and_hassh_campaign(full_ctx: DetectionContext, tmp_path: Path) -> None:
    bots = KnownBotRule().run(full_ctx)
    by_ip = {f.ips[0]: f for f in bots}
    assert by_ip["198.51.100.60"].severity == Severity.INFO and "Censys" in by_ip["198.51.100.60"].title
    assert "Go x/crypto/ssh" in by_ip["192.0.2.10"].title
    campaigns = HasshCampaignRule().run(full_ctx)
    assert len(campaigns) == 1 and len(campaigns[0].ips) == 8
    extra = tmp_path / "fp.yaml"
    extra.write_text(
        "- {name: Unit, field: hassh, pattern: '^hassh-tool-a$', technique: T1584.005, severity: high}\n"
        "- {name: Broken, field: nope, pattern: x}\n- {name: BadRe, field: command, pattern: '('}\n"
    )
    assert [fp.name for fp in load_extra_fingerprints(str(extra))] == ["Unit"]
    assert load_extra_fingerprints(str(tmp_path / "missing.yaml")) == []
    ctx = DetectionContext(full_ctx.events, RulesConfig(extra_fingerprints_file=str(extra)))
    assert any(f.details["fingerprint"] == "Unit" for f in KnownBotRule().run(ctx))


def test_rules_on_empty_context() -> None:
    empty = ctx_from([])
    for rule in all_rules():
        assert rule.run(empty) == [], rule.rule_id


def test_rule_metadata_is_complete() -> None:
    for rule in all_rules():
        assert rule.rule_id and rule.name and rule.category and rule.summary
        assert all(t in TECHNIQUES for t in rule.techniques)


def test_programs_of() -> None:
    assert programs_of("cd /tmp && ls -la | grep x; A=1 sudo whoami") == [
        ("cd", ["/tmp"]),
        ("ls", ["-la"]),
        ("grep", ["x"]),
        ("whoami", []),
    ]
    assert programs_of("") == []


# --------------------------------------------------------------------------- findings & ATT&CK


def test_finding_validation_and_uid() -> None:
    kwargs = {
        "rule_id": "R",
        "title": "t",
        "category": "c",
        "severity": Severity.LOW,
        "confidence": 1.7,
        "technique_id": "T1110",
        "ips": ["192.0.2.1"],
        "explanation": "x",
        "evidence": [str(i) for i in range(80)],
        "evidence_count": 80,
        "first_seen": BASE,
        "last_seen": BASE,
    }
    f = Finding(**kwargs)  # type: ignore[arg-type]
    assert f.confidence == 1.0 and len(f.evidence) == 50 and f.tactic == "Credential Access"
    assert f.uid == Finding(**kwargs).uid  # type: ignore[arg-type]
    assert f.to_row(BASE)["severity"] == "low"
    with pytest.raises(KeyError):
        Finding(**{**kwargs, "technique_id": "T9999"})  # type: ignore[arg-type]
    assert Severity.parse("High") == Severity.HIGH and Severity.parse(2) == Severity.LOW
    assert ramp(5, 0, 10) == 0.5 and ramp(5, 10, 10) == 0.0 and ramp(11, 10, 10) == 1.0
    assert evidence_of(pd.DataFrame()) == []


def test_attack_catalogue() -> None:
    t = technique("T1098.004")
    assert t.tactic == "Persistence" and t.url.endswith("/T1098/004/")
    assert tactic_rank("Reconnaissance") == 0 and tactic_rank("Nope") == 14


# --------------------------------------------------------------------------- ML


def test_features_and_ml(full_ctx: DetectionContext) -> None:
    feats = ip_features(full_ctx.events)
    assert list(feats.columns) == list(FEATURES)
    assert feats.loc["192.0.2.10", "auth_attempts"] == 15
    assert feats.loc["203.0.113.20", "n_commands"] == 6
    assert feats.loc["198.51.100.30", "empty_connections"] == 3
    z = robust_z(feats)
    assert z.shape == feats.shape
    cfg = MLConfig(min_samples=10, min_cluster_size=3)
    result = score_anomalies(feats, cfg)
    assert result.scores.between(0, 1).all() and result.flags.any()
    top = explain(result.scores.idxmax(), feats, result.zscores)
    assert top and "typical" in describe_deviation(top)
    clusters = cluster_attackers(feats, cfg, {"192.0.2.10": ["SSH password guessing (brute force)"]})
    assert clusters.clusters and set(clusters.coords.columns) == {"x", "y"}
    assert any("brute-forcers" in c.label for c in clusters.clusters)
    with pytest.raises(ValueError):
        score_anomalies(feats.head(3), cfg)
    with pytest.raises(ValueError):
        cluster_attackers(feats.head(3), cfg)
    dbscan = cluster_attackers(feats, MLConfig(min_samples=10, clustering="dbscan", min_cluster_size=3))
    assert len(dbscan.labels) == len(feats)
    assert ip_features(full_ctx.events.iloc[0:0]).empty


def test_archetype_labels() -> None:
    base = dict.fromkeys(FEATURES, 0.0)
    assert archetype(pd.Series({**base, "n_commands": 8, "mean_session_s": 600, "cmd_gap_cv": 1.2})).startswith(
        "Interactive"
    )
    assert archetype(pd.Series({**base, "n_commands": 3, "n_urls": 1})).startswith("Malware droppers")
    assert archetype(pd.Series({**base, "n_commands": 2})).startswith("Post-login bots")
    assert archetype(pd.Series({**base, "n_http": 30, "n_paths": 25})).startswith("Web content")
    assert archetype(pd.Series({**base, "n_http": 2, "n_urls": 1})).startswith("Web exploit")
    assert archetype(pd.Series({**base, "n_http": 1})) == "Web probes"
    assert (
        archetype(pd.Series({**base, "auth_attempts": 30, "n_usernames": 20, "pw_user_ratio": 0.05}))
        == "Password sprayers"
    )
    assert (
        archetype(pd.Series({**base, "auth_attempts": 30, "n_usernames": 20, "pw_user_ratio": 1, "pw_per_user": 1}))
        == "Credential stuffers"
    )
    assert archetype(pd.Series({**base, "auth_attempts": 30, "n_usernames": 1, "pw_per_user": 30})).startswith(
        "SSH/Telnet"
    )
    assert archetype(pd.Series({**base, "n_ports": 3})).startswith("Port")
    assert archetype(pd.Series({**base, "auth_attempts": 1})).startswith("Low-volume")
    assert archetype(pd.Series(base)) == "Connection-only probes"


def test_context_helpers(full_ctx: DetectionContext) -> None:
    assert HONEYTOKEN in set(full_ctx.http["honeytoken"].dropna())
    assert "192.0.2.10" in full_ctx.ips
    assert (full_ctx.auth["auth_method"] != "publickey").all()


def test_geoip_database_discovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import maxminddb

    from honeyintel.engine.enrich import GEO_CREDITS, MaxMindProvider, geo_attribution

    opened: list[str] = []

    class FakeDB:
        def __init__(self, path: str) -> None:
            opened.append(Path(path).name)

        def close(self) -> None:
            pass

    monkeypatch.setattr(maxminddb, "open_database", FakeDB)
    assert not MaxMindProvider(tmp_path / "missing").available
    for name in ("dbip-city-lite-2026-09.mmdb", "dbip-city-lite-2026-10.mmdb", "dbip-asn-lite-2026-10.mmdb"):
        (tmp_path / name).write_bytes(b"")
    provider = MaxMindProvider(tmp_path)
    assert opened == ["dbip-city-lite-2026-10.mmdb", "dbip-asn-lite-2026-10.mmdb"]  # newest month wins
    assert provider.available and provider.source == "dbip"
    (tmp_path / "GeoLite2-City.mmdb").write_bytes(b"")
    opened.clear()
    assert MaxMindProvider(tmp_path).source == "maxmind+dbip"  # GeoLite2 preferred, DB-IP still supplies ASN
    assert opened == ["GeoLite2-City.mmdb", "dbip-asn-lite-2026-10.mmdb"]
    assert geo_attribution(["dbip+static", None, "none"]) == [GEO_CREDITS["dbip"]]
    assert geo_attribution(["static", "dbip", "maxmind+rdns"]) == [GEO_CREDITS["maxmind"], GEO_CREDITS["dbip"]]


def test_geo_credits_reach_report(loaded, cfg) -> None:  # type: ignore[no-untyped-def]
    from sqlalchemy import text

    from honeyintel.engine.enrich import GEO_CREDITS
    from honeyintel.reporting import stats
    from honeyintel.reporting.report import build_report_data, render

    engine, _ = loaded
    assert stats.geo_credits(engine) == []  # fixture data comes from the static demo file only
    with engine.begin() as conn:
        conn.execute(text("UPDATE ip_info SET source = 'dbip' WHERE ip = (SELECT MIN(ip) FROM ip_info)"))
    assert stats.geo_credits(engine) == [GEO_CREDITS["dbip"]]
    data = build_report_data(engine, cfg, None, None)
    assert "IP geolocation by DB-IP" in render(data, "html") and "IP geolocation by DB-IP" in render(data, "md")


def test_enrich_all_retries_empty_rows_once_geoip_exists(loaded, cfg, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    from honeyintel.engine.enrich import MaxMindProvider, enrich_all

    engine, summary = loaded
    assert enrich_all(engine, cfg) == 0  # everything cached, no GeoIP database
    monkeypatch.setattr(MaxMindProvider, "available", property(lambda self: True))
    assert enrich_all(engine, cfg) == summary.n_ips  # cached-but-empty rows are retried
    assert enrich_all(engine, cfg, force=True) == summary.n_ips

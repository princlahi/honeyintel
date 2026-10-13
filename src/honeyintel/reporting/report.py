"""Threat report generator (self-contained HTML + Markdown).

The HTML report has no external resources at all (inline CSS, inline SVG
charts) so it can be e-mailed, archived or opened offline.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jinja2
import markupsafe
import pandas as pd
from sqlalchemy.engine import Engine

from honeyintel import __version__
from honeyintel.config import AppConfig
from honeyintel.engine.attack import TECHNIQUES
from honeyintel.engine.indicators import mask_password
from honeyintel.reporting import stats
from honeyintel.reporting.anonymize import anonymize_text, make_anonymizer
from honeyintel.reporting.charts import PALETTE, columns_svg, hbar_svg
from honeyintel.textutil import shorten

TEMPLATE_DIR = Path(__file__).parent / "templates"

# (technique prefixes, title, advice)
RECOMMENDATIONS: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (
        ("T1110",),
        "Eliminate password-based remote login",
        "Disable SSH password authentication (keys or certificates only), never ship default credentials, "
        "enforce MFA on web logins and rate-limit authentication (fail2ban / reverse-proxy limits). Every "
        "credential observed in this report is being tried against the whole internet right now.",
    ),
    (
        ("T1595",),
        "Shrink the exposed surface",
        "Expose only services that must be public, keep admin interfaces behind a VPN or allow-list, and "
        "assume any listening port is found within minutes. Scanning volume is background noise - use it "
        "to verify exposure, not as an alert in itself.",
    ),
    (
        ("T1190",),
        "Patch internet-facing applications first",
        "Prioritise patches for the CVEs probed here and put a WAF / reverse-proxy rule set in front of web "
        "apps (Log4Shell lookups, command-injection metacharacters, traversal sequences). Keep an inventory "
        "of what is exposed so you know whether a probe can land.",
    ),
    (
        ("T1552.001", "T1078"),
        "Never serve configuration or VCS files",
        "Block dotfiles (/.env, /.git/) and backups at the web server, keep secrets out of the web root and "
        "rotate any credential that has ever been exposed. The honeytoken replay shows harvested secrets are "
        "tried against other services within hours.",
    ),
    (
        ("T1105",),
        "Restrict egress from servers",
        "Servers rarely need outbound HTTP to arbitrary IPs. Default-deny egress (or proxy it), block the "
        "payload URLs/hosts in this report, and alert on wget/curl writing to /tmp, /dev/shm or /var/tmp "
        "followed by chmod +x.",
    ),
    (
        ("T1496",),
        "Detect and block cryptomining",
        "Alert on sustained CPU saturation and on connections to mining pools (stratum+tcp, pool domains). "
        "Block known pool domains at DNS/egress.",
    ),
    (
        ("T1098", "T1053", "T1136", "T1543", "T1037", "T1546"),
        "Monitor persistence locations",
        "Use file-integrity monitoring on authorized_keys, cron directories, systemd units, rc scripts and "
        "shell profiles; alert on new local accounts and password changes outside change windows.",
    ),
    (
        ("T1070", "T1562"),
        "Ship logs off-host in real time",
        "Attackers clear history and flush firewalls. Forward auth, command and firewall logs to a remote "
        "collector immediately so local tampering does not erase the evidence.",
    ),
    (
        ("T1090",),
        "Disable SSH forwarding where unused",
        "Set AllowTcpForwarding no (and PermitTunnel no) in sshd_config unless a host is meant to be a jump "
        "box; compromised hosts are routinely used as proxies for spam and credential stuffing.",
    ),
    (
        ("T1584",),
        "Share and consume indicators",
        "Feed the attacker IPs, HASSH fingerprints and payload hashes from the STIX export into blocklists and "
        "share them with peers (ISAC, abuse contacts). Many sources are compromised devices, so prefer "
        "time-limited blocks over permanent ones.",
    ),
    (
        ("T1082", "T1083", "T1033", "T1057", "T1016", "T1049", "T1087"),
        "Alert on discovery bursts after login",
        "Discovery commands are harmless alone but a burst of uname / cat /proc/cpuinfo / whoami right after a "
        "new login is a strong compromise signal on production hosts.",
    ),
)


def recommendations(techniques: set[str]) -> list[dict[str, Any]]:
    """Recommendations whose technique prefixes were observed."""
    out = []
    for prefixes, title, text in RECOMMENDATIONS:
        hits = sorted(t for t in techniques if t.startswith(prefixes))
        if hits:
            out.append({"title": title, "text": text, "techniques": hits})
    return out


_CODE_SPAN = re.compile(r"`([^`]{1,300})`")


def code_spans(value: object) -> markupsafe.Markup:
    """Escape, then render `backtick` spans as <code> (safe: runs on escaped text)."""
    escaped = str(markupsafe.escape(value))
    # safe: `escaped` is already HTML-escaped and the substitution only adds a fixed <code> tag
    rendered = _CODE_SPAN.sub(lambda m: f"<code>{m.group(1)}</code>", escaped)
    return markupsafe.Markup(rendered)  # noqa: S704


def _environment() -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATE_DIR)),
        # HTML templates are autoescaped; the Markdown template must not be.
        autoescape=lambda name: bool(name and name.endswith(".html.j2")),  # noqa: S701
        trim_blocks=True,
        lstrip_blocks=True,
        undefined=jinja2.StrictUndefined,
    )
    env.filters["codespans"] = code_spans
    return env


def _fmt_ts(value: Any) -> str:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return "-"
    ts = pd.Timestamp(value)
    return "-" if pd.isna(ts) else ts.strftime("%Y-%m-%d %H:%M UTC")


def _records(df: pd.DataFrame, limit: int | None = None) -> list[dict[str, Any]]:
    if df is None or df.empty:
        return []
    return (df.head(limit) if limit else df).to_dict(orient="records")


def executive_summary(d: dict[str, Any]) -> list[str]:
    """Plain-English summary paragraphs derived from the report data."""
    s = d["summary"]
    if s["events"] == 0:
        return ["No honeypot activity was recorded in the selected period."]
    sensors = ", ".join(f"{k.upper()} ({v:,} events)" for k, v in s["sensors"].items())
    paras = [
        f"Between {d['period_start']} and {d['period_end']} the honeypot sensors ({sensors}) recorded "
        f"{s['events']:,} events from {s['ips']:,} unique source IPs"
        + (f" in {s['countries']} countries" if s["countries"] else "")
        + f". Attackers made {s['auth']:,} login attempts; {s['auth_ok']:,} were allowed into the fake shell, "
        f"where {s['commands']:,} commands were typed. The web decoy received {s['http']:,} HTTP requests."
    ]
    sev = d["severity_counts"]
    if d["n_findings"]:
        top_tech = ", ".join(f"{t['technique_id']} {t['technique_name']} ({t['ips']} IPs)" for t in d["coverage_top"])
        paras.append(
            f"The detection engine produced {d['n_findings']} findings "
            f"({sev.get('critical', 0)} critical, {sev.get('high', 0)} high, {sev.get('medium', 0)} medium) "
            f"covering {d['n_techniques']} MITRE ATT&CK techniques. The most widespread were: {top_tech}."
        )
    highlights = []
    if d["honeytoken"]:
        highlights.append(
            "a credential that existed only in the decoy /.env file was harvested and replayed against the "
            "login services - direct evidence of automated secret harvesting"
        )
    if d["cves"]:
        highlights.append(
            f"web exploitation attempts targeted {len(d['cves'])} known CVEs ({', '.join(d['cves'][:6])})"
        )
    if d["category_ips"].get("cryptominer"):
        highlights.append(f"{d['category_ips']['cryptominer']} IP(s) tried to deploy cryptominers")
    if d["category_ips"].get("persistence"):
        highlights.append(f"{d['category_ips']['persistence']} IP(s) attempted persistence (SSH keys, cron, accounts)")
    if d["category_ips"].get("ingress_tool_transfer"):
        highlights.append(f"{d['category_ips']['ingress_tool_transfer']} IP(s) tried to download attacker tooling")
    if highlights:
        paras.append("Notable: " + "; ".join(highlights) + ".")
    if d["clusters"]:
        largest = d["clusters"][0]
        paras.append(
            f"Behavioural clustering grouped attackers into {len(d['clusters'])} campaigns; the largest is "
            f"'{largest['label']}' with {largest['n_members']} IPs. The Isolation Forest flagged "
            f"{d['n_anomalies']} attacker(s) whose behaviour differs markedly from the automated background noise."
        )
    return paras


def build_report_data(
    engine: Engine,
    cfg: AppConfig,
    start: datetime | None,
    end: datetime | None,
    anonymize: bool | None = None,
) -> dict[str, Any]:
    """Collect everything the templates need (already anonymised if requested)."""
    anon_on = cfg.reporting.anonymize if anonymize is None else anonymize
    anon_ip: Callable[[str], str] = (
        make_anonymizer(cfg.reporting.anonymize_mode, cfg.reporting.anonymize_salt) if anon_on else (lambda ip: ip)
    )

    def anon_text(text: Any) -> str:
        return anonymize_text(str(text or ""), anon_ip) if anon_on else str(text or "")

    lo, hi = stats.data_bounds(engine)
    start = start or lo
    end = end or hi
    n = cfg.reporting.top_n
    summ = stats.summary(engine, start, end)
    f = stats.findings(engine, start, end)
    coverage = stats.technique_coverage(f)

    span_h = ((end - start).total_seconds() / 3600) if (start and end) else 0
    tl = stats.timeline(engine, start, end, "h" if span_h <= 96 else "D")
    series = tl.groupby("bucket")["count"].sum() if not tl.empty else pd.Series(dtype=float)

    users = stats.top_values(engine, "username", "auth.attempt", start, end, n)
    pwds = stats.top_values(engine, "password", "auth.attempt", start, end, n)
    pairs = stats.top_credentials(engine, start, end, n)
    if anon_on:
        pwds["value"] = pwds["value"].map(lambda p: mask_password(str(p)))
        pairs["password"] = pairs["password"].map(lambda p: mask_password(str(p)))
    cmds = stats.top_values(engine, "command", "shell.command", start, end, n)
    cmds["value"] = cmds["value"].map(lambda c: anon_text(shorten(c, 110)))
    paths = stats.top_values(engine, "http_path", "http.request", start, end, n)
    paths["value"] = paths["value"].map(lambda c: anon_text(shorten(c, 90)))
    agents = stats.top_values(engine, "user_agent", "http.request", start, end, n)
    agents["value"] = agents["value"].map(lambda c: shorten(c, 90))
    ports = stats.top_ports(engine, start, end)
    geo = stats.geo(engine, start, end)
    countries = stats.country_counts(geo)
    asns = stats.asn_counts(geo)
    notable = stats.notable_attackers(engine, start, end, n)
    if not notable.empty:
        notable["ip"] = notable["ip"].map(anon_ip)
        notable["titles"] = notable["titles"].map(anon_text)
    camp = stats.campaigns(engine)
    clusters = _records(camp["clusters"].drop(columns=["members", "profile"], errors="ignore"))
    ip_scores = camp["ips"]
    n_anomalies = int(ip_scores["is_anomaly"].sum()) if not ip_scores.empty else 0

    sev_counts = f["severity"].value_counts().to_dict() if not f.empty else {}
    category_ips: dict[str, int] = {}
    if not f.empty:
        for cat, grp in f.groupby("category"):
            category_ips[str(cat)] = len({ip for lst in grp["ips"] for ip in lst[:1]})
    cves = sorted({c for d in (f["details"] if not f.empty else []) for c in d.get("cves", [])})
    honeytoken = bool(not f.empty and (f["rule_id"] == "HONEYTOKEN_REUSE").any())

    top_findings = []
    for _, row in f.head(40).iterrows():
        top_findings.append(
            {
                "title": row["title"],
                "severity": row["severity"],
                "confidence": row["confidence"],
                "technique_id": row["technique_id"],
                "technique_name": row["technique_name"],
                "tactic": row["tactic"],
                "ips": ", ".join(anon_ip(ip) for ip in row["ips"][:4]) + (" …" if len(row["ips"]) > 4 else ""),
                "explanation": anon_text(row["explanation"]),
                "first_seen": _fmt_ts(row["first_seen"]),
                "detector": row["detector"],
            }
        )

    ind = stats.indicators(engine)
    ind_counts = ind["kind"].value_counts().to_dict() if not ind.empty else {}
    top_urls = _records(ind[ind["kind"] == "url"][["value", "count", "n_sources"]], 10) if not ind.empty else []
    for u in top_urls:
        u["value"] = anon_text(shorten(u["value"], 100))
    top_hashes = _records(ind[ind["kind"] == "sha256"][["value", "count", "n_sources"]], 10) if not ind.empty else []

    techniques = set(f["technique_id"]) if not f.empty else set()
    data: dict[str, Any] = {
        "title": "Honeypot Threat Intelligence Report",
        "organization": cfg.reporting.organization,
        "period_start": _fmt_ts(start),
        "period_end": _fmt_ts(end),
        "generated": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "version": __version__,
        "anonymized": anon_on,
        "anonymize_mode": cfg.reporting.anonymize_mode,
        "summary": summ,
        "n_findings": len(f),
        "severity_counts": sev_counts,
        "category_ips": category_ips,
        "n_techniques": len(techniques),
        "coverage": _records(coverage),
        "coverage_top": _records(coverage.sort_values("ips", ascending=False), 3) if not coverage.empty else [],
        "findings": top_findings,
        "users": _records(users),
        "passwords": _records(pwds),
        "pairs": _records(pairs),
        "commands": _records(cmds),
        "paths": _records(paths),
        "agents": _records(agents),
        "ports": _records(ports, 12),
        "countries": _records(countries, n),
        "geo_credits": stats.geo_credits(engine),
        "asns": _records(asns, n),
        "notable": _records(notable),
        "clusters": clusters,
        "n_anomalies": n_anomalies,
        "cves": cves,
        "honeytoken": honeytoken,
        "indicator_counts": ind_counts,
        "top_urls": top_urls,
        "top_hashes": top_hashes,
        "recommendations": recommendations(techniques),
        "attack_urls": {tid: TECHNIQUES[tid].url for tid in TECHNIQUES},
        "charts": {
            "timeline": columns_svg(list(series.index), [float(v) for v in series.values]) if not series.empty else "",
            "countries": hbar_svg(
                countries["country"].head(n).tolist(), countries["ips"].head(n).astype(float).tolist(), color=PALETTE[2]
            )
            if not countries.empty
            else "",
            "usernames": hbar_svg(users["value"].astype(str).tolist(), users["count"].astype(float).tolist())
            if not users.empty
            else "",
            "passwords": hbar_svg(
                pwds["value"].astype(str).tolist(), pwds["count"].astype(float).tolist(), color=PALETTE[1]
            )
            if not pwds.empty
            else "",
        },
    }
    data["executive_summary"] = executive_summary(data)
    return data


def render(data: dict[str, Any], fmt: str) -> str:
    """Render report data as ``html`` or ``md``."""
    env = _environment()
    template = env.get_template("report.html.j2" if fmt == "html" else "report.md.j2")
    return template.render(**data)


def generate_report(
    engine: Engine,
    cfg: AppConfig,
    start: datetime | None = None,
    end: datetime | None = None,
    formats: tuple[str, ...] = ("html", "md"),
    anonymize: bool | None = None,
    out_dir: Path | None = None,
) -> list[Path]:
    """Write the report in the requested formats and return the file paths."""
    data = build_report_data(engine, cfg, start, end, anonymize)
    target = out_dir or cfg.resolve(cfg.reporting.out_dir)
    target.mkdir(parents=True, exist_ok=True)
    stem = "threat-report-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S") + ("-anon" if data["anonymized"] else "")
    paths = []
    for fmt in formats:
        if fmt not in ("html", "md"):
            raise ValueError(f"unknown report format: {fmt}")
        path = target / f"{stem}.{fmt}"
        path.write_bytes(render(data, fmt).encode("utf-8"))
        paths.append(path)
    return paths

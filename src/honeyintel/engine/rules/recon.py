"""Reconnaissance and scanning (T1595.x)."""

from __future__ import annotations

import re

import pandas as pd

from honeyintel.engine.context import DetectionContext
from honeyintel.engine.findings import Finding, Severity, evidence_of, ramp, span
from honeyintel.engine.rules.base import Rule

INTERACTIVE_TYPES = {"auth.attempt", "shell.command", "http.request", "ssh.forward_request"}

SENSITIVE_PATHS = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.\w+)?|\.git/(?:config|HEAD|index)|\.svn/|\.hg/|\.aws/credentials|\.ssh/id_[rd]sa|"
    r"id_rsa|\.htpasswd|\.htaccess|\.DS_Store|\.npmrc|\.dockercfg|\.docker/config\.json|docker-compose\.ya?ml|"
    r"\.vscode/sftp\.json|wp-config\.php(?:\.bak|\.old|\.save|~|\.txt)?|config\.(?:php|json|ya?ml)(?:\.bak)?|"
    r"(?:backup|db|dump|database|site)\.(?:sql|zip|tar\.gz|tgz|rar)|phpinfo\.php|info\.php|server-status|"
    r"\.bash_history|web\.config|application\.(?:properties|ya?ml)|credentials\.json|secrets?\.(?:json|ya?ml))$"
)


def empty_connections(events: pd.DataFrame) -> pd.DataFrame:
    """Connections (session_id) that never authenticated, typed a command or sent a request."""
    conns = events.groupby(["src_ip", "session_id"]).agg(
        types=("event_type", lambda s: set(s)), first=("ts", "min"), dst_port=("dst_port", "first")
    )
    mask = conns["types"].map(lambda t: not (t & INTERACTIVE_TYPES) and "connection.open" in t)
    return conns[mask].reset_index()


class ServiceScanRule(Rule):
    rule_id = "RECON_SERVICE_SCAN"
    name = "Port / service scanning"
    category = "recon"
    techniques = ("T1595.001",)
    summary = (
        "One IP touching >= 3 honeypot ports, or opening >= 3 connections that never authenticate or send "
        "a request (banner grabbing) - sweeping address space for exposed services."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        cfg = ctx.cfg
        ev = ctx.events
        if ev.empty:
            return []
        conn_open = ev[ev["event_type"] == "connection.open"]
        ports = conn_open.groupby("src_ip")["dst_port"].nunique()
        empty = empty_connections(ev)
        empty_counts = empty.groupby("src_ip").size()
        findings = []
        for ip in sorted(set(ports.index) | set(empty_counts.index)):
            n_ports = int(ports.get(ip, 0))
            n_empty = int(empty_counts.get(ip, 0))
            if n_ports < cfg.scan_min_ports and n_empty < cfg.scan_min_empty_connections:
                continue
            ip_open = conn_open[conn_open["src_ip"] == ip]
            first, last = span(ip_open)
            port_list = sorted(int(p) for p in ip_open["dst_port"].dropna().unique())
            parts = []
            if n_ports >= cfg.scan_min_ports:
                parts.append(f"connected to {n_ports} different honeypot ports ({', '.join(map(str, port_list))})")
            if n_empty >= cfg.scan_min_empty_connections:
                parts.append(f"opened {n_empty} connection(s) that never logged in or sent a request (banner grabs)")
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Port / service scanning",
                    category=self.category,
                    severity=Severity.LOW,
                    confidence=0.5 + 0.25 * ramp(n_ports, cfg.scan_min_ports - 1, 6) + 0.25 * ramp(n_empty, 2, 20),
                    technique_id="T1595.001",
                    ips=[ip],
                    explanation=(
                        f"{ip} " + " and ".join(parts) + ". Touching many services without using them is what "
                        "internet-wide scanners do while mapping exposed hosts."
                    ),
                    evidence=evidence_of(ip_open),
                    evidence_count=len(ip_open),
                    first_seen=first,
                    last_seen=last,
                    details={"ports": port_list, "empty_connections": n_empty},
                )
            )
        return findings


class WebWordlistScanRule(Rule):
    rule_id = "RECON_WEB_WORDLIST"
    name = "Web content / wordlist scanning"
    category = "recon"
    techniques = ("T1595.003",)
    summary = (
        "One IP requesting >= 15 distinct paths with >= 60% error responses - brute-forcing directory "
        "and file names from a wordlist (gobuster, dirbuster, ffuf...)."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        cfg = ctx.cfg
        http = ctx.http
        findings = []
        for ip, grp in http.groupby("src_ip"):
            paths = grp["http_path"].nunique()
            if paths < cfg.web_scan_min_paths:
                continue
            errors = float((grp["http_status"].fillna(0) >= 400).mean())
            if errors < cfg.web_scan_min_error_ratio:
                continue
            first, last = span(grp)
            sample = grp["http_path"].dropna().drop_duplicates().head(8).tolist()
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Web content / wordlist scanning",
                    category=self.category,
                    severity=Severity.LOW,
                    confidence=0.55
                    + 0.25 * ramp(paths, cfg.web_scan_min_paths, cfg.web_scan_min_paths * 8)
                    + 0.2 * errors,
                    technique_id="T1595.003",
                    ips=[str(ip)],
                    explanation=(
                        f"{ip} requested {paths} distinct paths ({len(grp)} requests) and {errors:.0%} of them "
                        f"returned errors. Examples: {', '.join(sample)}. Requesting many guessed paths that mostly "
                        "do not exist is wordlist-driven content discovery."
                    ),
                    evidence=evidence_of(grp),
                    evidence_count=len(grp),
                    first_seen=first,
                    last_seen=last,
                    details={"distinct_paths": int(paths), "error_ratio": round(errors, 3), "sample_paths": sample},
                )
            )
        return findings


class SensitiveFileProbeRule(Rule):
    rule_id = "RECON_SENSITIVE_FILES"
    name = "Sensitive file / secret probing"
    category = "recon"
    techniques = ("T1595.003",)
    summary = (
        "Requests for files that commonly leak secrets (/.env, /.git/config, backups, credentials, "
        "phpinfo, server-status) - hunting for exposed credentials and configuration."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        http = ctx.http
        if http.empty:
            return []
        hits = http[http["http_path"].fillna("").map(lambda p: bool(SENSITIVE_PATHS.search(p)))]
        findings = []
        for ip, grp in hits.groupby("src_ip"):
            paths = sorted(grp["http_path"].unique())
            served_token = bool(grp["honeytoken"].notna().any())
            first, last = span(grp)
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Sensitive file / secret probing",
                    category=self.category,
                    severity=Severity.MEDIUM if served_token else Severity.LOW,
                    confidence=0.6 + 0.4 * ramp(len(paths), 1, 5),
                    technique_id="T1595.003",
                    ips=[str(ip)],
                    explanation=(
                        f"{ip} requested {len(paths)} file(s) that typically contain secrets or configuration: "
                        f"{', '.join(paths[:8])}. "
                        + (
                            "The decoy served a fake credential (honeytoken) in response, so any later use of it "
                            "will be detected."
                            if served_token
                            else "Exposed .env/.git/backup files are a common source of leaked credentials."
                        )
                    ),
                    evidence=evidence_of(grp),
                    evidence_count=len(grp),
                    first_seen=first,
                    last_seen=last,
                    details={"paths": paths, "honeytoken_served": served_token},
                )
            )
        return findings

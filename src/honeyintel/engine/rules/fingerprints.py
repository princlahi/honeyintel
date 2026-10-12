"""Known-bot fingerprints: user agents, SSH client versions, HASSH, credential wordlists, loader commands.

The built-in list only contains fingerprints that are publicly documented and
stable. Add your own (e.g. HASSH values from published threat-intel feeds)
with ``engine.rules.extra_fingerprints_file`` - a YAML list of::

    - name: "My botnet"
      kind: botnet               # scanner | research | vuln_scanner | content_scanner |
                                 # exploit_tool | bruteforce_tool | bot_library | botnet
      field: hassh               # user_agent | client_version | hassh | command
      pattern: "^b5752e36ba6c5979a575e43178908adf$"   # regex, case-insensitive
      technique: T1584.005
      severity: medium
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from honeyintel.engine.attack import TECHNIQUES
from honeyintel.engine.context import DetectionContext
from honeyintel.engine.findings import Finding, Severity, evidence_of, ramp, span
from honeyintel.engine.rules.base import Rule
from honeyintel.logutil import get_logger

log = get_logger(__name__)

FIELDS = {"user_agent": "user_agent", "client_version": "client_version", "hassh": "hassh", "command": "command"}


@dataclass(frozen=True)
class Fingerprint:
    """A known tool / bot signature."""

    name: str
    kind: str
    field: str
    pattern: re.Pattern[str]
    technique: str
    severity: Severity
    confidence: float = 0.9


def _fp(
    name: str,
    kind: str,
    field: str,
    pattern: str,
    technique: str,
    severity: Severity,
    confidence: float = 0.9,
    flags: int = re.IGNORECASE,
) -> Fingerprint:
    return Fingerprint(name, kind, field, re.compile(pattern, flags), technique, severity, confidence)


DEFAULT_FINGERPRINTS: tuple[Fingerprint, ...] = (
    # internet scanners / research projects (benign-ish, but still unsolicited)
    _fp("Masscan", "scanner", "user_agent", r"masscan", "T1595.001", Severity.LOW),
    _fp("ZGrab", "scanner", "user_agent", r"zgrab", "T1595.001", Severity.LOW),
    _fp("Nmap Scripting Engine", "scanner", "user_agent", r"nmap scripting engine", "T1595.002", Severity.LOW),
    _fp("Censys", "research", "user_agent", r"censysinspect", "T1595.001", Severity.INFO),
    _fp(
        "Palo Alto Expanse",
        "research",
        "user_agent",
        r"expanse,? a palo alto networks company",
        "T1595.001",
        Severity.INFO,
    ),
    _fp("internet-measurement.com", "research", "user_agent", r"internet-measurement\.com", "T1595.001", Severity.INFO),
    _fp("LeakIX", "research", "user_agent", r"l9explore|l9tcpid|leakix", "T1595.002", Severity.INFO),
    # offensive / vulnerability tooling
    _fp("Nuclei", "vuln_scanner", "user_agent", r"nuclei", "T1595.002", Severity.MEDIUM),
    _fp("Nikto", "vuln_scanner", "user_agent", r"nikto", "T1595.002", Severity.MEDIUM),
    _fp("WPScan", "vuln_scanner", "user_agent", r"wpscan", "T1595.002", Severity.MEDIUM),
    _fp("sqlmap", "exploit_tool", "user_agent", r"sqlmap", "T1190", Severity.MEDIUM),
    _fp("Gobuster", "content_scanner", "user_agent", r"gobuster", "T1595.003", Severity.LOW),
    _fp("ffuf", "content_scanner", "user_agent", r"fuzz faster u fool", "T1595.003", Severity.LOW),
    _fp("feroxbuster", "content_scanner", "user_agent", r"feroxbuster", "T1595.003", Severity.LOW),
    _fp("DirBuster", "content_scanner", "user_agent", r"dirbuster", "T1595.003", Severity.LOW),
    _fp("THC Hydra", "bruteforce_tool", "user_agent", r"\(hydra\)|thc-hydra", "T1110", Severity.MEDIUM),
    _fp("Mirai-variant HTTP client", "botnet", "user_agent", r"^hello,? ?world$", "T1584.005", Severity.MEDIUM),
    # SSH client implementations common in automated tooling
    _fp("Go x/crypto/ssh client", "bot_library", "client_version", r"^SSH-2\.0-Go$", "T1110", Severity.LOW, 0.6),
    _fp(
        "libssh / libssh2 client", "bot_library", "client_version", r"libssh[-_]0\.|libssh2", "T1110", Severity.LOW, 0.6
    ),
    _fp("Paramiko client", "bot_library", "client_version", r"paramiko", "T1110", Severity.LOW, 0.6),
    _fp("ZGrab SSH", "scanner", "client_version", r"zgrab", "T1595.001", Severity.LOW),
    _fp("Nmap SSH probe", "scanner", "client_version", r"nmap", "T1595.002", Severity.LOW),
    # loader behaviour
    # Mirai-style loaders run "/bin/busybox <RANDOM UPPERCASE>" to confirm a real shell: case-sensitive.
    _fp(
        "Mirai-family busybox check",
        "botnet",
        "command",
        r"(?:^|[;\s/])busybox\s+[A-Z]{4,}\s*$",
        "T1584.005",
        Severity.MEDIUM,
        0.85,
        0,
    ),
)

# Publicly documented default credentials hard-coded in Mirai's scanner (2016 source release).
MIRAI_CREDENTIALS: frozenset[tuple[str, str]] = frozenset(
    tuple(pair.split(":", 1))  # type: ignore[misc]
    for pair in (
        "root:xc3511 root:vizxv root:admin admin:admin root:888888 root:xmhdipc root:default root:juantech "
        "root:123456 root:54321 support:support root: admin:password root:root root:12345 user:user admin: "
        "root:pass admin:admin1234 root:1111 admin:smcadmin admin:1111 root:666666 root:password root:1234 "
        "root:klv123 Administrator:admin service:service supervisor:supervisor guest:guest guest:12345 "
        "admin1:password administrator:1234 666666:666666 888888:888888 ubnt:ubnt root:klv1234 root:Zte521 "
        "root:hi3518 root:jvbzd root:anko root:zlxx. root:7ujMko0vizxv root:7ujMko0admin root:system root:ikwb "
        "root:dreambox root:user root:realtek root:00000000 admin:1111111 admin:1234 admin:12345 admin:54321 "
        "admin:123456 admin:7ujMko0admin admin:pass admin:meinsm tech:tech"
    ).split(" ")
)
# Pairs that are specific to IoT firmware (not generic weak passwords).
MIRAI_DISTINCTIVE: frozenset[str] = frozenset(
    "xc3511 vizxv xmhdipc juantech klv123 klv1234 hi3518 jvbzd anko zlxx. 7ujMko0vizxv 7ujMko0admin ikwb "
    "dreambox realtek smcadmin meinsm Zte521".split()
)


def load_extra_fingerprints(path: str | None) -> list[Fingerprint]:
    """Load user fingerprints from YAML; invalid entries are skipped with a warning."""
    if not path:
        return []
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    except (OSError, yaml.YAMLError) as exc:
        log.warning("cannot load fingerprint file", extra={"file": path, "error": str(exc)})
        return []
    out = []
    for entry in data if isinstance(data, list) else []:
        try:
            if entry["field"] not in FIELDS or entry.get("technique", "T1584.005") not in TECHNIQUES:
                raise ValueError("bad field/technique")
            out.append(
                _fp(
                    str(entry["name"]),
                    str(entry.get("kind", "botnet")),
                    str(entry["field"]),
                    str(entry["pattern"]),
                    str(entry.get("technique", "T1584.005")),
                    Severity.parse(entry.get("severity", "medium")),
                    float(entry.get("confidence", 0.9)),
                )
            )
        except (KeyError, ValueError, TypeError, re.error) as exc:
            log.warning("skipping invalid fingerprint", extra={"entry": str(entry)[:200], "error": str(exc)})
    return out


class KnownBotRule(Rule):
    rule_id = "KNOWN_BOT_FINGERPRINT"
    name = "Known bot / tool fingerprint"
    category = "known_bot"
    techniques = ("T1595.001", "T1595.002", "T1595.003", "T1190", "T1110", "T1584.005")
    summary = (
        "User agents (masscan, zgrab, Nuclei, Nikto, sqlmap, gobuster, 'Hello, world' Mirai variants...), "
        "SSH client strings (Go, libssh, paramiko, ZGrab), Mirai busybox checks and user-supplied HASSH/regex fingerprints."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        fingerprints = list(DEFAULT_FINGERPRINTS) + load_extra_fingerprints(ctx.cfg.extra_fingerprints_file)
        ev = ctx.events
        findings = []
        for fp in fingerprints:
            col = FIELDS[fp.field]
            values = ev[col].dropna()
            if values.empty:
                continue
            mask = values.astype(str).map(lambda v, fp=fp: bool(fp.pattern.search(v.strip())))
            matched = ev.loc[mask[mask].index]
            for ip, grp in matched.groupby("src_ip"):
                first, last = span(grp)
                example = str(grp[col].iloc[0])[:120]
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=f"Known {fp.kind.replace('_', ' ')}: {fp.name}",
                        category=self.category,
                        severity=fp.severity,
                        confidence=fp.confidence,
                        technique_id=fp.technique,
                        ips=[str(ip)],
                        explanation=(
                            f"{ip} presented the {fp.field.replace('_', ' ')} '{example}', a known fingerprint of "
                            f"{fp.name} ({fp.kind.replace('_', ' ')}), in {len(grp)} event(s)."
                        ),
                        evidence=evidence_of(grp),
                        evidence_count=len(grp),
                        first_seen=first,
                        last_seen=last,
                        details={"fingerprint": fp.name, "kind": fp.kind, "field": fp.field, "value": example},
                        key=fp.name,
                    )
                )
        return findings


class MiraiWordlistRule(Rule):
    rule_id = "KNOWN_BOT_WORDLIST"
    name = "Mirai-family default credential list"
    category = "known_bot"
    techniques = ("T1584.005",)
    summary = (
        ">= 4 of an IP's login pairs come from Mirai's hard-coded IoT default credential list (at least one "
        "IoT-specific pair such as root:xc3511) and make up >= 50% of its attempts."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        auth = ctx.auth
        if auth.empty:
            return []
        df = auth.assign(pair=list(zip(auth["username"].fillna(""), auth["password"].fillna(""), strict=True)))
        df = df.assign(mirai=df["pair"].map(lambda p: p in MIRAI_CREDENTIALS))
        findings = []
        for ip, grp in df.groupby("src_ip"):
            hits = grp[grp["mirai"]]
            distinct = set(hits["pair"])
            share = len(hits) / len(grp)
            if len(distinct) < ctx.cfg.bot_wordlist_min_matches or share < 0.5:
                continue
            if not any(p in MIRAI_DISTINCTIVE for _, p in distinct):
                continue
            first, last = span(hits)
            sample = ", ".join(f"{u}:{p}" for u, p in sorted(distinct)[:5])
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Mirai-family default credential list",
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=0.6 + 0.4 * share * ramp(len(distinct), ctx.cfg.bot_wordlist_min_matches - 1, 12),
                    technique_id="T1584.005",
                    ips=[str(ip)],
                    explanation=(
                        f"{len(distinct)} of {ip}'s credential pairs ({share:.0%} of its attempts) come from the IoT "
                        f"default-credential list hard-coded in Mirai, e.g. {sample}. The source is very likely an "
                        "infected IoT device that is part of a Mirai-derived botnet."
                    ),
                    evidence=evidence_of(hits),
                    evidence_count=len(hits),
                    first_seen=first,
                    last_seen=last,
                    details={"matched_pairs": [f"{u}:{p}" for u, p in sorted(distinct)], "share": round(share, 3)},
                )
            )
        return findings


class HasshCampaignRule(Rule):
    rule_id = "HASSH_SHARED_TOOLING"
    name = "Shared SSH tooling across many IPs (HASSH)"
    category = "campaign"
    techniques = ("T1584.005",)
    summary = (
        "The same HASSH client fingerprint used by >= 5 IPs that all attempted logins (stock OpenSSH "
        "clients excluded) - one tool running on many hosts, i.e. a botnet / campaign."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        ev = ctx.events
        kex = ev[ev["event_type"] == "client.kex"].dropna(subset=["hassh"])
        if kex.empty:
            return []
        versions = ev[ev["event_type"] == "client.version"].groupby("src_ip")["client_version"].first()
        auth_ips = set(ctx.auth["src_ip"])
        findings = []
        for hassh, grp in kex.groupby("hassh"):
            ips = sorted(set(grp["src_ip"]))
            if len(ips) < ctx.cfg.hassh_campaign_min_ips:
                continue
            client_versions = versions.reindex(ips).dropna()
            if not client_versions.empty and client_versions.str.startswith("SSH-2.0-OpenSSH").mean() > 0.5:
                continue
            active = [ip for ip in ips if ip in auth_ips]
            if len(active) / len(ips) < 0.8:
                continue
            first, last = span(grp)
            top_version = client_versions.value_counts().index[0] if not client_versions.empty else "unknown"
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=f"Shared SSH tooling across {len(ips)} IPs",
                    category=self.category,
                    severity=Severity.LOW,
                    confidence=0.55 + 0.4 * ramp(len(ips), ctx.cfg.hassh_campaign_min_ips, 50),
                    technique_id="T1584.005",
                    ips=ips,
                    explanation=(
                        f"{len(ips)} different IPs connected with the identical SSH client fingerprint "
                        f"HASSH {hassh} (client '{top_version}') and {len(active)} of them attempted logins. "
                        "HASSH depends on the SSH library and its configuration, not on the host, so the same "
                        "tool is running on all of these machines - typically one botnet or campaign."
                    ),
                    evidence=evidence_of(grp),
                    evidence_count=len(grp),
                    first_seen=first,
                    last_seen=last,
                    details={"hassh": hassh, "client_version": top_version, "n_ips": len(ips)},
                    key=str(hassh),
                )
            )
        return findings

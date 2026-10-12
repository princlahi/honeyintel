"""Credential attacks: brute force, password spraying, credential stuffing, honeytoken replay.

Per (source IP, service) the engine computes ``attempts``, distinct
``usernames`` (U), distinct ``passwords`` (P) and distinct ``pairs``, then
classifies the *shape* of the attack. The classes are mutually exclusive and
evaluated in this order:

1. **Password spraying** (T1110.003): U >= ``spraying_min_usernames`` and
   P / U <= ``spraying_max_password_ratio`` - a few passwords tried across many
   accounts (avoids per-account lockouts).
2. **Password guessing / brute force** (T1110.001): attempts >=
   ``bruteforce_min_attempts`` and pairs / U > ``stuffing_max_passwords_per_user``
   - many passwords per account.
3. **Credential stuffing** (T1110.004): U >= ``stuffing_min_usernames``,
   P >= ``stuffing_min_passwords`` and pairs / U <= ``stuffing_max_passwords_per_user``
   - replaying a list of distinct username:password combos, ~one per account.

**Distributed spraying** looks across IPs: one password that is the main
password of >= ``distributed_spray_min_ips`` IPs which, between them, cover
>= ``distributed_spray_min_usernames`` usernames with little overlap (the
username list was divided between bots).
"""

from __future__ import annotations

import pandas as pd

from honeyintel.config import RulesConfig
from honeyintel.engine.context import DetectionContext
from honeyintel.engine.findings import Finding, Severity, evidence_of, ramp, span
from honeyintel.engine.rules.base import Rule
from honeyintel.textutil import shorten

SERVICE_LABEL = {"ssh": "SSH", "telnet": "Telnet", "http": "HTTP login"}


def credential_stats(auth: pd.DataFrame) -> pd.DataFrame:
    """Per (src_ip, sensor) statistics of password authentication attempts."""
    if auth.empty:
        return pd.DataFrame(
            columns=["src_ip", "sensor", "attempts", "successes", "usernames", "passwords", "pairs", "first", "last"]
        )
    df = auth.assign(
        username=auth["username"].fillna(""),
        password=auth["password"].fillna(""),
    )
    df = df.assign(pair=df["username"] + "\x00" + df["password"])
    g = df.groupby(["src_ip", "sensor"])
    stats = g.agg(
        attempts=("event_id", "size"),
        successes=("auth_success", "sum"),
        usernames=("username", "nunique"),
        passwords=("password", "nunique"),
        pairs=("pair", "nunique"),
        first=("ts", "min"),
        last=("ts", "max"),
    ).reset_index()
    stats["successes"] = stats["successes"].astype(int)
    stats["pw_per_user"] = stats["pairs"] / stats["usernames"].clip(lower=1)
    stats["pw_user_ratio"] = stats["passwords"] / stats["usernames"].clip(lower=1)
    return stats


def classify(row: pd.Series, cfg: RulesConfig) -> str | None:
    """Return ``spraying`` / ``guessing`` / ``stuffing`` / ``None`` (see module docstring)."""
    if row["usernames"] >= cfg.spraying_min_usernames and row["pw_user_ratio"] <= cfg.spraying_max_password_ratio:
        return "spraying"
    if row["attempts"] >= cfg.bruteforce_min_attempts and row["pw_per_user"] > cfg.stuffing_max_passwords_per_user:
        return "guessing"
    if (
        row["usernames"] >= cfg.stuffing_min_usernames
        and row["passwords"] >= cfg.stuffing_min_passwords
        and row["pw_per_user"] <= cfg.stuffing_max_passwords_per_user
    ):
        return "stuffing"
    return None


def _top(series: pd.Series, n: int = 3) -> str:
    counts = series.fillna("").value_counts().head(n)
    return ", ".join(f"'{shorten(v, 24)}' ({c})" for v, c in counts.items())


class _CredentialPatternRule(Rule):
    pattern: str

    def run(self, ctx: DetectionContext) -> list[Finding]:
        auth = ctx.auth
        stats = credential_stats(auth)
        findings: list[Finding] = []
        for _, row in stats.iterrows():
            if classify(row, ctx.cfg) != self.pattern:
                continue
            ev = auth[(auth["src_ip"] == row["src_ip"]) & (auth["sensor"] == row["sensor"])]
            findings.append(self.build(row, ev, ctx.cfg))
        return findings

    def build(self, row: pd.Series, ev: pd.DataFrame, cfg: RulesConfig) -> Finding:
        raise NotImplementedError

    @staticmethod
    def _common(row: pd.Series, ev: pd.DataFrame) -> dict:
        first, last = span(ev)
        minutes = max(1.0, (last - first).total_seconds() / 60)
        return {
            "first": first,
            "last": last,
            "minutes": minutes,
            "service": SERVICE_LABEL.get(row["sensor"], row["sensor"]),
            "success_note": (
                f" {int(row['successes'])} attempt(s) were accepted by the honeypot, so the actor reached the fake shell."
                if row["successes"]
                else ""
            ),
            "details": {
                "service": row["sensor"],
                "attempts": int(row["attempts"]),
                "successes": int(row["successes"]),
                "distinct_usernames": int(row["usernames"]),
                "distinct_passwords": int(row["passwords"]),
                "distinct_pairs": int(row["pairs"]),
                "top_usernames": ev["username"].fillna("").value_counts().head(5).to_dict(),
                "rate_per_min": round(float(row["attempts"]) / minutes, 2),
            },
        }


class BruteForceRule(_CredentialPatternRule):
    rule_id = "CRED_BRUTE_FORCE"
    name = "Password guessing (brute force)"
    category = "bruteforce"
    techniques = ("T1110.001",)
    summary = (
        "Many passwords tried against the same few accounts (>= 10 attempts and > 2 passwords per "
        "username) on SSH, Telnet or a web login form. Classic dictionary attack."
    )
    pattern = "guessing"

    def build(self, row: pd.Series, ev: pd.DataFrame, cfg: RulesConfig) -> Finding:
        c = self._common(row, ev)
        attempts = int(row["attempts"])
        return Finding(
            rule_id=self.rule_id,
            title=f"{c['service']} password guessing (brute force)",
            category=self.category,
            severity=Severity.HIGH if row["successes"] else Severity.MEDIUM,
            confidence=0.55 + 0.45 * ramp(attempts, cfg.bruteforce_min_attempts, cfg.bruteforce_min_attempts * 10),
            technique_id="T1110.001",
            ips=[row["src_ip"]],
            explanation=(
                f"{row['src_ip']} made {attempts} {c['service']} login attempts in {c['minutes']:.0f} minute(s) "
                f"({attempts / c['minutes']:.1f}/min), trying {int(row['passwords'])} different passwords against "
                f"{int(row['usernames'])} username(s) - about {row['pw_per_user']:.1f} passwords per account. "
                f"Most-tried usernames: {_top(ev['username'])}. Cycling many passwords per account is the "
                f"signature of password guessing.{c['success_note']}"
            ),
            evidence=evidence_of(ev),
            evidence_count=len(ev),
            first_seen=c["first"],
            last_seen=c["last"],
            details=c["details"],
            key=str(row["sensor"]),
        )


class PasswordSprayRule(_CredentialPatternRule):
    rule_id = "CRED_PASSWORD_SPRAY"
    name = "Password spraying"
    category = "password_spraying"
    techniques = ("T1110.003",)
    summary = (
        "Few passwords tried across many usernames (>= 8 usernames, passwords/usernames <= 0.34) - "
        "designed to stay under per-account lockout thresholds."
    )
    pattern = "spraying"

    def build(self, row: pd.Series, ev: pd.DataFrame, cfg: RulesConfig) -> Finding:
        c = self._common(row, ev)
        users = int(row["usernames"])
        return Finding(
            rule_id=self.rule_id,
            title=f"{c['service']} password spraying",
            category=self.category,
            severity=Severity.HIGH if row["successes"] else Severity.MEDIUM,
            confidence=0.5
            + 0.3 * ramp(users, cfg.spraying_min_usernames, cfg.spraying_min_usernames * 5)
            + 0.2 * (1 - min(1.0, row["pw_user_ratio"] / max(cfg.spraying_max_password_ratio, 1e-9))),
            technique_id="T1110.003",
            ips=[row["src_ip"]],
            explanation=(
                f"{row['src_ip']} tried only {int(row['passwords'])} password(s) ({_top(ev['password'], 2)}) "
                f"against {users} different {c['service']} usernames ({int(row['attempts'])} attempts). "
                "Reusing a handful of passwords across many accounts is password spraying, which avoids "
                f"per-account lockouts.{c['success_note']}"
            ),
            evidence=evidence_of(ev),
            evidence_count=len(ev),
            first_seen=c["first"],
            last_seen=c["last"],
            details=c["details"] | {"passwords": ev["password"].fillna("").value_counts().head(5).to_dict()},
            key=str(row["sensor"]),
        )


class CredentialStuffingRule(_CredentialPatternRule):
    rule_id = "CRED_STUFFING"
    name = "Credential stuffing"
    category = "credential_stuffing"
    techniques = ("T1110.004",)
    summary = (
        "Many distinct username:password pairs with roughly one password per username (>= 8 usernames, "
        ">= 8 passwords, <= 2 passwords per username) - replay of a combo list from breaches."
    )
    pattern = "stuffing"

    def build(self, row: pd.Series, ev: pd.DataFrame, cfg: RulesConfig) -> Finding:
        c = self._common(row, ev)
        pairs = int(row["pairs"])
        uniqueness = pairs / max(1, int(row["attempts"]))
        return Finding(
            rule_id=self.rule_id,
            title=f"{c['service']} credential stuffing",
            category=self.category,
            severity=Severity.HIGH if row["successes"] else Severity.MEDIUM,
            confidence=0.5
            + 0.5 * ramp(pairs, cfg.stuffing_min_usernames, cfg.stuffing_min_usernames * 10) * uniqueness,
            technique_id="T1110.004",
            ips=[row["src_ip"]],
            explanation=(
                f"{row['src_ip']} tried {pairs} distinct username:password pairs over {int(row['usernames'])} "
                f"usernames and {int(row['passwords'])} passwords, averaging {row['pw_per_user']:.1f} password(s) "
                "per username. Each account is tried with its 'own' password, which is how leaked combo lists "
                f"are replayed (credential stuffing) rather than guessed.{c['success_note']}"
            ),
            evidence=evidence_of(ev),
            evidence_count=len(ev),
            first_seen=c["first"],
            last_seen=c["last"],
            details=c["details"],
            key=str(row["sensor"]),
        )


class DistributedSprayRule(Rule):
    rule_id = "CRED_DISTRIBUTED_SPRAY"
    name = "Distributed password spraying"
    category = "password_spraying"
    techniques = ("T1110.003",)
    summary = (
        "One password that is the main password of >= 3 IPs which split >= 10 usernames between them "
        "with little overlap - a coordinated, low-and-slow spray from many hosts."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        cfg = ctx.cfg
        auth = ctx.auth.assign(password=ctx.auth["password"].fillna(""), username=ctx.auth["username"].fillna(""))
        if auth.empty:
            return []
        per_ip_total = auth.groupby("src_ip").size()
        findings: list[Finding] = []
        for (service, password), grp in auth.groupby(["sensor", "password"]):
            if not password or grp["username"].nunique() < cfg.distributed_spray_min_usernames:
                continue
            counts = grp.groupby("src_ip").size()
            share = counts / per_ip_total.reindex(counts.index)
            members = share[share >= 0.5].index.tolist()
            if len(members) < cfg.distributed_spray_min_ips:
                continue
            sub = grp[grp["src_ip"].isin(members)]
            per_ip_users = sub.groupby("src_ip")["username"].nunique()
            union = sub["username"].nunique()
            partition = union / max(1, int(per_ip_users.sum()))
            if union < cfg.distributed_spray_min_usernames or partition < 0.7:
                continue
            first, last = span(sub)
            successes = int(sub["auth_success"].sum())
            ips = per_ip_users.sort_values(ascending=False).index.tolist()
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=f"Distributed {SERVICE_LABEL.get(str(service), service)} password spraying ({len(ips)} IPs)",
                    category=self.category,
                    severity=Severity.HIGH if successes else Severity.MEDIUM,
                    confidence=0.5 + 0.25 * ramp(len(ips), cfg.distributed_spray_min_ips, 10) + 0.25 * partition,
                    technique_id="T1110.003",
                    ips=ips,
                    explanation=(
                        f"{len(ips)} IPs used the same password '{shorten(password, 24)}' as their main password "
                        f"against {union} different usernames, and the username lists barely overlap "
                        f"(partition score {partition:.2f}). The accounts were divided between hosts - a "
                        "coordinated, distributed password spray designed to evade per-IP thresholds."
                    ),
                    evidence=evidence_of(sub),
                    evidence_count=len(sub),
                    first_seen=first,
                    last_seen=last,
                    details={
                        "service": service,
                        "password": password,
                        "distinct_usernames": int(union),
                        "partition_score": round(partition, 3),
                        "attempts_per_ip": {ip: int(counts[ip]) for ip in ips},
                    },
                    key=f"{service}|{password}",
                )
            )
        return findings


class HoneytokenReuseRule(Rule):
    rule_id = "HONEYTOKEN_REUSE"
    name = "Harvested honeytoken credential replayed"
    category = "honeytoken"
    techniques = ("T1552.001",)
    summary = (
        "The unique password embedded in the decoy /.env or /.git/config was later used to log in - "
        "proof the actor harvested credentials from files and replayed them. Near-zero false positives."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        http = ctx.http
        served = http[http["honeytoken"].notna()]
        if served.empty:
            return []
        findings = []
        for token, fetches in served.groupby("honeytoken"):
            uses = ctx.auth[(ctx.auth["password"] == token) | (ctx.auth["username"] == token)]
            if uses.empty:
                continue
            users = uses["src_ip"].unique().tolist()
            fetchers = fetches["src_ip"].unique().tolist()
            same = bool(set(users) & set(fetchers))
            ev = pd.concat([fetches, uses]).sort_values("ts")
            first, last = span(ev)
            fetch_paths = ", ".join(sorted(fetches["http_path"].dropna().unique()))
            services = ", ".join(sorted(uses["sensor"].unique()))
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Honeytoken credential harvested and replayed",
                    category=self.category,
                    severity=Severity.CRITICAL,
                    confidence=0.99 if same else 0.95,
                    technique_id="T1552.001",
                    ips=users + [ip for ip in fetchers if ip not in users],
                    explanation=(
                        f"The decoy password served only in {fetch_paths} was downloaded by "
                        f"{', '.join(fetchers[:5])} and later used to authenticate against {services} by "
                        f"{', '.join(users[:5])} ({len(uses)} attempt(s)). The value exists nowhere else, so this "
                        "proves credentials were harvested from exposed files and replayed"
                        + (" by the same actor." if same else " - likely shared between attacker infrastructure.")
                    ),
                    evidence=evidence_of(ev),
                    evidence_count=len(ev),
                    first_seen=first,
                    last_seen=last,
                    details={
                        "fetched_by": fetchers,
                        "used_by": users,
                        "services": services,
                        "related_technique": "T1078",
                    },
                    key=str(token)[:12],
                )
            )
        return findings

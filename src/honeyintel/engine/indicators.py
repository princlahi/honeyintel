"""Indicator extraction and export (CSV, STIX 2.1).

Indicators: attacker IPs, payload URLs, file hashes (captured payloads),
HASSH fingerprints and credentials used. Each is deduplicated with first/last
seen, counts and (capped) source IPs.

Privacy defaults: STIX bundles exclude credentials unless explicitly
requested, and both exports can anonymise IPs and mask passwords (credential
lists from attackers may contain real victims' leaked passwords).
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pandas as pd

from honeyintel.engine.attack import TECHNIQUES

if TYPE_CHECKING:
    from honeyintel.engine.findings import Finding

STIX_NAMESPACE = uuid.UUID("2c6b8c8e-6e0f-4a43-9a3b-7c1e0f0e2a11")  # honeyintel's UUIDv5 namespace
MAX_SOURCES = 25


@dataclass
class Indicator:
    """A deduplicated indicator."""

    kind: str  # ipv4 | ipv6 | url | sha256 | hassh | credential
    value: str
    first_seen: datetime
    last_seen: datetime
    count: int
    sources: list[str] = field(default_factory=list)
    n_sources: int = 0
    context: dict[str, Any] = field(default_factory=dict)

    def to_row(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "first_seen": pd.Timestamp(self.first_seen).to_pydatetime(),
            "last_seen": pd.Timestamp(self.last_seen).to_pydatetime(),
            "count": int(self.count),
            "n_sources": int(self.n_sources),
            "sources": json.dumps(self.sources[:MAX_SOURCES]),
            "context": json.dumps(self.context, default=str),
        }

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> Indicator:
        return cls(
            kind=row["kind"],
            value=row["value"],
            first_seen=pd.Timestamp(row["first_seen"]).to_pydatetime(),
            last_seen=pd.Timestamp(row["last_seen"]).to_pydatetime(),
            count=int(row["count"]),
            sources=json.loads(row["sources"] or "[]"),
            n_sources=int(row["n_sources"]),
            context=json.loads(row["context"] or "{}"),
        )


def _grouped(
    df: pd.DataFrame, key: str, kind: str, context: Callable[[pd.DataFrame], dict[str, Any]] | None = None
) -> list[Indicator]:
    out = []
    for value, grp in df.groupby(key):
        sources = grp["src_ip"].value_counts().index.tolist()
        out.append(
            Indicator(
                kind=kind,
                value=str(value),
                first_seen=grp["ts"].min(),
                last_seen=grp["ts"].max(),
                count=len(grp),
                sources=sources[:MAX_SOURCES],
                n_sources=len(sources),
                context=context(grp) if context else {},
            )
        )
    return out


def extract_indicators(events: pd.DataFrame, findings: list[Finding] | None = None) -> list[Indicator]:
    """Extract deduplicated indicators from prepared events (see engine.context)."""
    if events.empty:
        return []
    findings = findings or []
    ip_ctx: dict[str, dict[str, Any]] = {}
    for f in findings:
        for ip in f.ips:
            c = ip_ctx.setdefault(
                ip, {"max_severity": 0, "techniques": set(), "rules": set(), "kinds": set(), "confidence": 0.0}
            )
            c["max_severity"] = max(c["max_severity"], int(f.severity))
            c["techniques"].add(f.technique_id)
            c["rules"].add(f.rule_id)
            c["confidence"] = max(c["confidence"], f.confidence)
            if f.details.get("kind"):
                c["kinds"].add(f.details["kind"])
    indicators: list[Indicator] = []

    for ip, grp in events.groupby("src_ip"):
        c = ip_ctx.get(str(ip), {})
        kind = "ipv6" if ":" in str(ip) else "ipv4"
        indicators.append(
            Indicator(
                kind=kind,
                value=str(ip),
                first_seen=grp["ts"].min(),
                last_seen=grp["ts"].max(),
                count=len(grp),
                sources=[str(ip)],
                n_sources=1,
                context={
                    "max_severity": c.get("max_severity", 0),
                    "techniques": sorted(c.get("techniques", [])),
                    "rules": sorted(c.get("rules", [])),
                    "confidence": round(c.get("confidence", 0.5), 3),
                    "research_only": bool(c.get("kinds"))
                    and c.get("kinds") == {"research"}
                    and c.get("max_severity", 0) <= 1,
                    "sensors": sorted(grp["sensor"].unique().tolist()),
                },
            )
        )

    url_rows = events[events["url_list"].map(bool)][["ts", "src_ip", "event_type", "url_list"]].explode("url_list")
    url_rows = url_rows.rename(columns={"url_list": "url"}).dropna(subset=["url"])
    indicators += _grouped(
        url_rows,
        "url",
        "url",
        lambda g: {
            "seen_in": sorted(
                {
                    "shell" if t == "shell.command" else "http" if t == "http.request" else "capture"
                    for t in g["event_type"]
                }
            )
        },
    )

    hashes = events[(events["event_type"] == "payload.capture") & events["sha256"].notna()]
    indicators += _grouped(hashes, "sha256", "sha256")

    kex = events[(events["event_type"] == "client.kex") & events["hassh"].notna()]
    indicators += _grouped(kex, "hassh", "hassh")

    auth = events[(events["event_type"] == "auth.attempt") & events["password"].notna()]
    if not auth.empty:
        auth = auth.assign(pair=auth["username"].fillna("") + ":" + auth["password"].fillna(""))
        indicators += _grouped(
            auth,
            "pair",
            "credential",
            lambda g: {
                "username": str(g["username"].iloc[0] or ""),
                "password": str(g["password"].iloc[0] or ""),
                "services": sorted(g["sensor"].unique().tolist()),
                "successes": int(g["auth_success"].sum()),
            },
        )
    return indicators


# --------------------------------------------------------------------------- anonymisation helpers


def mask_password(password: str) -> str:
    """Keep the first and last character: ``hunter2`` -> ``h*****2``."""
    if len(password) <= 2:
        return "*" * len(password)
    return password[0] + "*" * (len(password) - 2) + password[-1]


def _anon_indicator(ind: Indicator, anon_ip: Callable[[str], str]) -> Indicator:
    value, context = ind.value, dict(ind.context)
    if ind.kind in ("ipv4", "ipv6"):
        value = anon_ip(ind.value)
    elif ind.kind == "credential":
        user, pw = context.get("username", ""), context.get("password", "")
        context["password"] = mask_password(pw)
        value = f"{user}:{context['password']}"
    elif ind.kind == "url":
        from honeyintel.reporting.anonymize import anonymize_text

        value = anonymize_text(ind.value, anon_ip)
    return Indicator(
        ind.kind,
        value,
        ind.first_seen,
        ind.last_seen,
        ind.count,
        [anon_ip(s) for s in ind.sources],
        ind.n_sources,
        context,
    )


def prepare_for_export(
    indicators: list[Indicator], include_credentials: bool, anon_ip: Callable[[str], str] | None
) -> list[Indicator]:
    """Filter/anonymise indicators for export."""
    out = [i for i in indicators if include_credentials or i.kind != "credential"]
    if anon_ip is not None:
        out = [_anon_indicator(i, anon_ip) for i in out]
        # masking can merge distinct IPs/credentials into one value: deduplicate
        merged: dict[tuple[str, str], Indicator] = {}
        for ind in out:
            key = (ind.kind, ind.value)
            if key in merged:
                m = merged[key]
                m.count += ind.count
                m.n_sources += ind.n_sources
                m.first_seen, m.last_seen = min(m.first_seen, ind.first_seen), max(m.last_seen, ind.last_seen)
            else:
                merged[key] = ind
        out = list(merged.values())
    return out


# --------------------------------------------------------------------------- CSV


def to_csv(indicators: list[Indicator]) -> str:
    """Render indicators as CSV text."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["kind", "value", "first_seen", "last_seen", "count", "n_sources", "sources", "context"])
    for i in sorted(indicators, key=lambda x: (x.kind, -x.count, x.value)):
        writer.writerow(
            [
                i.kind,
                i.value,
                _stix_ts(i.first_seen),
                _stix_ts(i.last_seen),
                i.count,
                i.n_sources,
                ";".join(i.sources[:MAX_SOURCES]),
                json.dumps(i.context, default=str, sort_keys=True),
            ]
        )
    return buf.getvalue()


# --------------------------------------------------------------------------- STIX 2.1


def _stix_ts(ts: Any) -> str:
    value = pd.Timestamp(ts)
    if value.tzinfo is None:
        value = value.tz_localize("UTC")
    value = value.tz_convert("UTC")
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def stix_id(kind: str, name: str) -> str:
    """Deterministic STIX identifier ``<type>--<uuid5>``."""
    return f"{kind}--{uuid.uuid5(STIX_NAMESPACE, f'{kind}:{name}')}"


def _q(value: str) -> str:
    """Escape a string literal for a STIX pattern."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def stix_pattern(ind: Indicator) -> str | None:
    if ind.kind == "ipv4":
        try:
            ipaddress.IPv4Address(ind.value)
        except ValueError:
            return None  # anonymised values are not valid addresses
        return f"[ipv4-addr:value = {_q(ind.value)}]"
    if ind.kind == "ipv6":
        try:
            ipaddress.IPv6Address(ind.value)
        except ValueError:
            return None
        return f"[ipv6-addr:value = {_q(ind.value)}]"
    if ind.kind == "url":
        return f"[url:value = {_q(ind.value)}]"
    if ind.kind == "sha256":
        return f"[file:hashes.'SHA-256' = {_q(ind.value)}]"
    if ind.kind == "credential":
        user = str(ind.context.get("username", ""))
        pw = str(ind.context.get("password", ""))
        return f"[user-account:account_login = {_q(user)} AND user-account:credential = {_q(pw)}]"
    return None


_NAMES = {
    "ipv4": "Honeypot attacker IP {v}",
    "ipv6": "Honeypot attacker IP {v}",
    "url": "Malware/payload URL {v}",
    "sha256": "Payload captured by honeypot (SHA-256 {v})",
    "credential": "Credential pair used in honeypot login attempts",
}


def to_stix_bundle(indicators: list[Indicator], organization: str, now: datetime | None = None) -> dict[str, Any]:
    """Build a STIX 2.1 bundle (identity, indicators, attack-patterns, relationships, report)."""
    now_s = _stix_ts(now or datetime.now(UTC))
    identity_id = stix_id("identity", organization)
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now_s,
            "modified": now_s,
            "name": organization,
            "identity_class": "organization",
            "description": "Low-interaction honeypot sensor network (honeyintel).",
        }
    ]
    patterns: dict[str, dict[str, Any]] = {}
    relationships: list[dict[str, Any]] = []

    def attack_pattern(tid: str) -> str:
        if tid not in patterns:
            t = TECHNIQUES[tid]
            patterns[tid] = {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": stix_id("attack-pattern", tid),
                "created": now_s,
                "modified": now_s,
                "name": t.name,
                "external_references": [{"source_name": "mitre-attack", "external_id": tid, "url": t.url}],
            }
        return str(patterns[tid]["id"])

    for ind in indicators:
        pattern = stix_pattern(ind)
        if pattern is None:
            continue
        research = bool(ind.context.get("research_only"))
        obj: dict[str, Any] = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": stix_id("indicator", f"{ind.kind}:{ind.value}"),
            "created_by_ref": identity_id,
            "created": now_s,
            "modified": now_s,
            "name": _NAMES[ind.kind].format(v=ind.value if ind.kind != "sha256" else ind.value[:16] + "..."),
            "description": (
                f"Observed {ind.count} time(s) from {ind.n_sources} source(s) between "
                f"{_stix_ts(ind.first_seen)} and {_stix_ts(ind.last_seen)}."
            ),
            "indicator_types": ["anomalous-activity" if research else "malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": _stix_ts(ind.first_seen),
            "confidence": round(100 * float(ind.context.get("confidence", 0.5))) if ind.kind.startswith("ip") else 70,
            "labels": [f"honeypot-{ind.kind}"],
        }
        objects.append(obj)
        techniques = list(ind.context.get("techniques", []))
        if ind.kind == "url":
            techniques = ["T1105"] if "shell" in ind.context.get("seen_in", []) else ["T1190"]
        elif ind.kind == "sha256":
            techniques = ["T1105"]
        elif ind.kind == "credential":
            techniques = ["T1110"]
        for tid in techniques:
            if tid not in TECHNIQUES:
                continue
            ap = attack_pattern(tid)
            relationships.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": stix_id("relationship", f"{obj['id']}>{ap}"),
                    "created": now_s,
                    "modified": now_s,
                    "relationship_type": "indicates",
                    "source_ref": obj["id"],
                    "target_ref": ap,
                }
            )
    objects.extend(patterns.values())
    objects.extend(relationships)
    refs = [o["id"] for o in objects if o["type"] != "identity"]
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": stix_id("report", f"{organization}:{now_s}"),
            "created_by_ref": identity_id,
            "created": now_s,
            "modified": now_s,
            "name": "Honeypot threat intelligence indicators",
            "description": "Indicators observed by low-interaction honeypot sensors, mapped to MITRE ATT&CK.",
            "report_types": ["threat-report"],
            "published": now_s,
            "object_refs": refs or [identity_id],
        }
    )
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}

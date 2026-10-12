"""Rule registry."""

from __future__ import annotations

from honeyintel.engine.rules.base import Rule
from honeyintel.engine.rules.credentials import (
    BruteForceRule,
    CredentialStuffingRule,
    DistributedSprayRule,
    HoneytokenReuseRule,
    PasswordSprayRule,
)
from honeyintel.engine.rules.fingerprints import HasshCampaignRule, KnownBotRule, MiraiWordlistRule
from honeyintel.engine.rules.recon import SensitiveFileProbeRule, ServiceScanRule, WebWordlistScanRule
from honeyintel.engine.rules.shell import (
    CryptominerRule,
    DefenseEvasionRule,
    DiscoveryRule,
    IngressToolTransferRule,
    PersistenceRule,
    ProxyAbuseRule,
)
from honeyintel.engine.rules.web import WebExploitRule


def all_rules() -> list[Rule]:
    """Fresh instances of every built-in rule, in reporting order."""
    return [
        BruteForceRule(),
        PasswordSprayRule(),
        CredentialStuffingRule(),
        DistributedSprayRule(),
        HoneytokenReuseRule(),
        ServiceScanRule(),
        WebWordlistScanRule(),
        SensitiveFileProbeRule(),
        WebExploitRule(),
        DiscoveryRule(),
        IngressToolTransferRule(),
        PersistenceRule(),
        CryptominerRule(),
        DefenseEvasionRule(),
        ProxyAbuseRule(),
        KnownBotRule(),
        MiraiWordlistRule(),
        HasshCampaignRule(),
    ]


__all__ = ["Rule", "all_rules"]

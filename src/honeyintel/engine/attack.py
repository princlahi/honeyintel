"""The subset of MITRE ATT&CK (Enterprise) techniques this platform maps to.

Only techniques that a low-interaction honeypot can actually observe are
listed. The first tactic of each technique is used as its primary tactic in
heatmaps and reports.
"""

from __future__ import annotations

from dataclasses import dataclass

TACTIC_ORDER: tuple[str, ...] = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)


@dataclass(frozen=True)
class Technique:
    """An ATT&CK technique or sub-technique."""

    id: str
    name: str
    tactics: tuple[str, ...]

    @property
    def tactic(self) -> str:
        return self.tactics[0]

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


_T = Technique
TECHNIQUES: dict[str, Technique] = {
    t.id: t
    for t in (
        _T("T1110", "Brute Force", ("Credential Access",)),
        _T("T1110.001", "Brute Force: Password Guessing", ("Credential Access",)),
        _T("T1110.003", "Brute Force: Password Spraying", ("Credential Access",)),
        _T("T1110.004", "Brute Force: Credential Stuffing", ("Credential Access",)),
        _T("T1595", "Active Scanning", ("Reconnaissance",)),
        _T("T1595.001", "Active Scanning: Scanning IP Blocks", ("Reconnaissance",)),
        _T("T1595.002", "Active Scanning: Vulnerability Scanning", ("Reconnaissance",)),
        _T("T1595.003", "Active Scanning: Wordlist Scanning", ("Reconnaissance",)),
        _T("T1190", "Exploit Public-Facing Application", ("Initial Access",)),
        _T("T1078", "Valid Accounts", ("Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion")),
        _T("T1552.001", "Unsecured Credentials: Credentials In Files", ("Credential Access",)),
        _T("T1059.004", "Command and Scripting Interpreter: Unix Shell", ("Execution",)),
        _T("T1082", "System Information Discovery", ("Discovery",)),
        _T("T1083", "File and Directory Discovery", ("Discovery",)),
        _T("T1033", "System Owner/User Discovery", ("Discovery",)),
        _T("T1057", "Process Discovery", ("Discovery",)),
        _T("T1016", "System Network Configuration Discovery", ("Discovery",)),
        _T("T1049", "System Network Connections Discovery", ("Discovery",)),
        _T("T1087.001", "Account Discovery: Local Account", ("Discovery",)),
        _T("T1105", "Ingress Tool Transfer", ("Command and Control",)),
        _T("T1090", "Proxy", ("Command and Control",)),
        _T("T1098", "Account Manipulation", ("Persistence", "Privilege Escalation")),
        _T("T1098.004", "Account Manipulation: SSH Authorized Keys", ("Persistence", "Privilege Escalation")),
        _T("T1136.001", "Create Account: Local Account", ("Persistence",)),
        _T("T1053.003", "Scheduled Task/Job: Cron", ("Persistence", "Execution", "Privilege Escalation")),
        _T("T1543.002", "Create or Modify System Process: Systemd Service", ("Persistence", "Privilege Escalation")),
        _T("T1037.004", "Boot or Logon Initialization Scripts: RC Scripts", ("Persistence", "Privilege Escalation")),
        _T(
            "T1546.004",
            "Event Triggered Execution: Unix Shell Configuration Modification",
            ("Persistence", "Privilege Escalation"),
        ),
        _T("T1070.003", "Indicator Removal: Clear Command History", ("Defense Evasion",)),
        _T("T1562.001", "Impair Defenses: Disable or Modify Tools", ("Defense Evasion",)),
        _T("T1562.004", "Impair Defenses: Disable or Modify System Firewall", ("Defense Evasion",)),
        _T("T1496", "Resource Hijacking", ("Impact",)),
        _T("T1584.005", "Compromise Infrastructure: Botnet", ("Resource Development",)),
    )
}


def technique(technique_id: str) -> Technique:
    """Look up a technique.

    Raises:
        KeyError: for unknown IDs (rules must only use catalogued techniques).
    """
    return TECHNIQUES[technique_id]


def tactic_rank(tactic: str) -> int:
    """Position of a tactic in the kill-chain order (unknown tactics sort last)."""
    try:
        return TACTIC_ORDER.index(tactic)
    except ValueError:
        return len(TACTIC_ORDER)

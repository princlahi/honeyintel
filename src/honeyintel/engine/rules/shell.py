"""Post-login behaviour inside the fake shell (and SSH tunnel abuse).

Command lines are parsed with the same quote-aware lexer the fake shell uses,
so ``a;b|c`` is understood as three programs, then matched against program
sets and fixed regular expressions (lower-cased text).
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable

import pandas as pd

from honeyintel.engine.context import DetectionContext
from honeyintel.engine.findings import Finding, Severity, evidence_of, ramp, span
from honeyintel.engine.rules.base import Rule
from honeyintel.sensors.fakeshell import ASSIGN_RE, WRAPPERS, extract_redirects, split_commands, tokenize
from honeyintel.textutil import shorten

MAX_PARSE = 4096


def programs_of(command: str) -> list[tuple[str, list[str]]]:
    """``[(program basename, args), ...]`` for every simple command in a line."""
    out: list[tuple[str, list[str]]] = []
    for _, stages in split_commands((command or "")[:MAX_PARSE]):
        for stage in stages:
            clean, _ = extract_redirects(stage)
            argv = tokenize(clean)
            while argv and (ASSIGN_RE.match(argv[0]) or argv[0] in WRAPPERS):
                argv = argv[1:]
            if argv:
                out.append((posixpath.basename(argv[0]) or argv[0], argv[1:]))
    return out


def _with_programs(commands: pd.DataFrame) -> pd.DataFrame:
    df = commands.copy()
    df["command"] = df["command"].fillna("")
    df["lower"] = df["command"].str.lower()
    df["progs"] = [{p for p, _ in programs_of(c)} for c in df["command"]]
    return df


def _sample(lines: Iterable[str], n: int = 4) -> str:
    seen: list[str] = []
    for line in lines:
        s = shorten(line, 80)
        if s not in seen:
            seen.append(s)
        if len(seen) >= n:
            break
    return "; ".join(f"`{s}`" for s in seen)


# --------------------------------------------------------------------------- discovery

DISCOVERY: dict[str, tuple[str, frozenset[str], re.Pattern[str] | None]] = {
    "T1082": (
        "System information discovery",
        frozenset(
            "uname lscpu nproc free hostnamectl lsb_release dmidecode lspci nvidia-smi uptime df getconf arch".split()
        ),
        re.compile(r"/proc/(?:cpuinfo|meminfo|version)|/etc/(?:os-release|issue|lsb-release)"),
    ),
    "T1083": ("File and directory discovery", frozenset("ls find locate tree du dir".split()), None),
    "T1033": ("System owner / user discovery", frozenset("whoami id w who users last".split()), None),
    "T1057": ("Process discovery", frozenset("ps pgrep top".split()), None),
    "T1016": (
        "Network configuration discovery",
        frozenset("ifconfig ip route arp iwconfig".split()),
        re.compile(r"/etc/resolv\.conf|hostname\s+-i"),
    ),
    "T1049": ("Network connections discovery", frozenset("netstat ss lsof".split()), None),
    "T1087.001": (
        "Local account discovery",
        frozenset({"getent", "lastlog"}),
        re.compile(r"/etc/(?:passwd|shadow|group)\b"),
    ),
}


class DiscoveryRule(Rule):
    rule_id = "POST_DISCOVERY"
    name = "Host discovery commands"
    category = "discovery"
    techniques = tuple(DISCOVERY)
    summary = (
        "System, file, user, process and network discovery commands typed in the fake shell (uname, "
        "cat /proc/cpuinfo, ls, whoami, ps, ifconfig, cat /etc/passwd...). One finding per IP and technique."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        cmds = ctx.commands
        if cmds.empty:
            return []
        df = _with_programs(cmds)
        findings = []
        for tid, (label, progs, pattern) in DISCOVERY.items():
            mask = df["progs"].map(lambda p, progs=progs: bool(p & progs))
            if pattern is not None:
                mask = mask | df["lower"].map(lambda c, pattern=pattern: bool(pattern.search(c)))
            hits = df[mask]
            for ip, grp in hits.groupby("src_ip"):
                first, last = span(grp)
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=label,
                        category=self.category,
                        severity=Severity.LOW,
                        confidence=0.7 + 0.3 * ramp(len(grp), 1, 5),
                        technique_id=tid,
                        ips=[str(ip)],
                        explanation=(
                            f"After logging in, {ip} ran {len(grp)} {label.lower()} command(s): {_sample(grp['command'])}. "
                            "Attackers profile a new host (CPU, users, network) to decide what to deploy on it."
                        ),
                        evidence=evidence_of(grp),
                        evidence_count=len(grp),
                        first_seen=first,
                        last_seen=last,
                        details={"commands": grp["command"].head(20).tolist()},
                        key=tid,
                    )
                )
        return findings


# --------------------------------------------------------------------------- ingress tool transfer

DOWNLOAD_RE = re.compile(r"(?<![\w-])(?:wget|curl|tftp|ftpget|fetch|lwp-download)\s|/dev/tcp/|\bscp\s|\brsync\s")
EXECUTE_RE = re.compile(
    r"chmod\s+(?:-\w+\s+)*(?:[ugoa]*\+x|0?[0-7]*[1357][0-7]{0,2}\b)|\|\s*(?:ba|da|z)?sh\b|(?:^|[;&|\s])\./[\w.-]+"
    r"|\b(?:ba)?sh\s+[\w./-]+\.sh\b|/tmp/[\w.-]+\s*(?:;|&|$)"
)


class IngressToolTransferRule(Rule):
    rule_id = "POST_INGRESS_TOOL"
    name = "Download (and execute) of attacker tooling"
    category = "ingress_tool_transfer"
    techniques = ("T1105",)
    summary = (
        "wget/curl/tftp/ftpget (incl. busybox) fetching a remote file in the fake shell; severity rises "
        "when it is followed by chmod +x, ./file or | sh (download-and-execute). URLs are recorded, never fetched."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        cmds = ctx.commands
        if cmds.empty:
            return []
        df = cmds.assign(lower=cmds["command"].fillna("").str.lower())
        dl = df[df["lower"].map(lambda c: bool(DOWNLOAD_RE.search(c))) | df["url_list"].map(bool)]
        findings = []
        for ip, grp in dl.groupby("src_ip"):
            sessions = set(grp["attacker_session"].dropna())
            scope = df[
                (df["src_ip"] == ip) & (df["attacker_session"].isin(sessions) if sessions else df["src_ip"] == ip)
            ]
            executed = bool(scope["lower"].map(lambda c: bool(EXECUTE_RE.search(c))).any())
            urls = sorted({u for lst in grp["url_list"] for u in (lst or [])})
            first, last = span(grp)
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Download-and-execute of attacker tooling" if executed else "Download of attacker tooling",
                    category=self.category,
                    severity=Severity.HIGH if executed else Severity.MEDIUM,
                    confidence=(0.9 if urls else 0.7) + (0.08 if executed else 0.0),
                    technique_id="T1105",
                    ips=[str(ip)],
                    explanation=(
                        f"{ip} tried to transfer tools onto the host with {len(grp)} command(s): {_sample(grp['command'], 3)}. "
                        + (
                            f"Payload URLs (recorded as indicators, never fetched): {', '.join(urls[:5])}. "
                            if urls
                            else ""
                        )
                        + (
                            "The same session then made the file executable or piped it to a shell - a "
                            "download-and-execute chain typical of botnet loaders and miners."
                            if executed
                            else "No execution step was observed."
                        )
                    ),
                    evidence=evidence_of(grp),
                    evidence_count=len(grp),
                    first_seen=first,
                    last_seen=last,
                    details={"urls": urls[:50], "executed": executed},
                )
            )
        return findings


# --------------------------------------------------------------------------- persistence

PERSISTENCE: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (tid, label, re.compile(p))
    for tid, label, p in (
        (
            "T1098.004",
            "SSH authorized_keys persistence",
            r"authorized_keys|>>?\s*\S*\.ssh/|ssh-(?:rsa|ed25519|dss)\s+aaaa",
        ),
        ("T1053.003", "Cron job persistence", r"\bcrontab\b(?!\s+-l\b)|/etc/cron|/var/spool/cron"),
        ("T1098", "Account password manipulation", r"\bchpasswd\b|(?<![/\w.-])passwd\b|\busermod\b"),
        ("T1136.001", "Local account creation", r"\b(?:useradd|adduser)\b"),
        (
            "T1543.002",
            "Systemd service persistence",
            r"systemctl\s+enable|(?:>>?\s*|tee\s+(?:-a\s+)?|cp\s+\S+\s+|mv\s+\S+\s+)/(?:etc|lib)/systemd/system/",
        ),
        (
            "T1037.004",
            "RC script persistence",
            r"(?:>>?\s*|tee\s+(?:-a\s+)?|cp\s+\S+\s+|mv\s+\S+\s+)/etc/(?:rc\.local|init\.d/)|update-rc\.d|chkconfig\s+\S+\s+on",
        ),
        ("T1546.004", "Shell profile persistence", r">>?\s*\S*\.(?:bashrc|bash_profile|profile)\b"),
    )
)


class PersistenceRule(Rule):
    rule_id = "POST_PERSISTENCE"
    name = "Persistence attempts"
    category = "persistence"
    techniques = tuple(t for t, _, _ in PERSISTENCE)
    summary = (
        "authorized_keys edits, crontab/cron.d jobs, password changes, new accounts, systemd units, "
        "rc scripts and shell profile edits made in the fake shell."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        cmds = ctx.commands
        if cmds.empty:
            return []
        df = cmds.assign(lower=cmds["command"].fillna("").str.lower())
        findings = []
        for tid, label, pattern in PERSISTENCE:
            hits = df[df["lower"].map(lambda c, pattern=pattern: bool(pattern.search(c)))]
            for ip, grp in hits.groupby("src_ip"):
                first, last = span(grp)
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=label,
                        category=self.category,
                        severity=Severity.HIGH,
                        confidence=0.85 + 0.15 * ramp(len(grp), 1, 3),
                        technique_id=tid,
                        ips=[str(ip)],
                        explanation=(
                            f"{ip} attempted {label.lower()}: {_sample(grp['command'], 3)}. This is how intruders keep "
                            "access to a compromised host after the original credentials change."
                        ),
                        evidence=evidence_of(grp),
                        evidence_count=len(grp),
                        first_seen=first,
                        last_seen=last,
                        details={"commands": grp["command"].head(20).tolist()},
                        key=tid,
                    )
                )
        return findings


# --------------------------------------------------------------------------- cryptominers

MINER_STRONG = re.compile(
    r"xmrig|xmr-stak|\bminerd\b|cpuminer|ccminer|nbminer|lolminer|phoenixminer|stratum\+(?:tcp|ssl|tls)://|"
    r"--donate-level|nicehash|moneroocean|supportxmr|c3pool|nanopool|2miners|f2pool|hashvault|minexmr|"
    r"kdevtmpfsi|kinsing|cryptonight|randomx|-a\s+rx/0|--coin\s+monero"
)
MONERO_WALLET = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
MINER_WEAK = re.compile(r"/proc/cpuinfo|\bnproc\b|nvidia-smi|\blscpu\b|grep\s+-c\s+\^?processor")


class CryptominerRule(Rule):
    rule_id = "POST_CRYPTOMINER"
    name = "Cryptominer deployment"
    category = "cryptominer"
    techniques = ("T1496",)
    summary = (
        "Miner binaries/pools/flags in shell input (xmrig, stratum+tcp://, --donate-level, pool domains, "
        "Monero wallets, kinsing/kdevtmpfsi); CPU/GPU profiling raises confidence."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        cmds = ctx.commands
        if cmds.empty:
            return []
        df = cmds.assign(text=cmds["command"].fillna(""))
        df = df.assign(
            strong=df["text"].map(lambda c: bool(MINER_STRONG.search(c.lower()) or MONERO_WALLET.search(c))),
            weak=df["text"].map(lambda c: bool(MINER_WEAK.search(c.lower()))),
        )
        findings = []
        for ip, grp in df.groupby("src_ip"):
            strong = grp[grp["strong"]]
            if strong.empty:
                continue
            profiled = bool(grp["weak"].any())
            wallets = sorted({m for c in strong["text"] for m in MONERO_WALLET.findall(c)})
            first, last = span(strong)
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Cryptominer deployment",
                    category=self.category,
                    severity=Severity.HIGH,
                    confidence=0.75 + 0.2 * ramp(len(strong), 1, 3) + (0.05 if profiled else 0.0),
                    technique_id="T1496",
                    ips=[str(ip)],
                    explanation=(
                        f"{ip} issued {len(strong)} command(s) referencing mining software or pools: "
                        f"{_sample(strong['text'], 3)}."
                        + (" It also profiled CPU/GPU capacity first, a typical miner-loader step." if profiled else "")
                        + " Hijacking compute for cryptocurrency mining is the most common goal of SSH botnets."
                    ),
                    evidence=evidence_of(strong),
                    evidence_count=len(strong),
                    first_seen=first,
                    last_seen=last,
                    details={"wallets": wallets[:5], "hardware_profiling": profiled},
                )
            )
        return findings


# --------------------------------------------------------------------------- defense evasion

EVASION: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (tid, label, re.compile(p))
    for tid, label, p in (
        (
            "T1070.003",
            "Command history cleared",
            r"history\s+-c|unset\s+histfile|histfile=/dev/null|histsize=0|rm\s+(?:-\w+\s+)*\S*\.bash_history|"
            r">\s*\S*\.bash_history|ln\s+-sf?\s+/dev/null\s+\S*\.bash_history",
        ),
        (
            "T1562.004",
            "Firewall disabled or flushed",
            r"iptables\s+(?:-\w+\s+)*-(?:f|-flush|x)\b|ufw\s+disable|systemctl\s+(?:stop|disable)\s+(?:firewalld|ufw|iptables)|"
            r"service\s+(?:firewalld|iptables|ufw)\s+stop",
        ),
        (
            "T1562.001",
            "Security tooling disabled",
            r"setenforce\s+0|selinux=disabled|systemctl\s+(?:stop|disable)\s+(?:apparmor|auditd)|service\s+(?:apparmor|auditd)\s+stop",
        ),
    )
)


class DefenseEvasionRule(Rule):
    rule_id = "POST_DEFENSE_EVASION"
    name = "Defense evasion"
    category = "defense_evasion"
    techniques = tuple(t for t, _, _ in EVASION)
    summary = (
        "History clearing (history -c, unset HISTFILE), firewall flushing/disabling, SELinux/AppArmor/auditd disabling."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        cmds = ctx.commands
        if cmds.empty:
            return []
        df = cmds.assign(lower=cmds["command"].fillna("").str.lower())
        findings = []
        for tid, label, pattern in EVASION:
            hits = df[df["lower"].map(lambda c, pattern=pattern: bool(pattern.search(c)))]
            for ip, grp in hits.groupby("src_ip"):
                first, last = span(grp)
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=label,
                        category=self.category,
                        severity=Severity.MEDIUM,
                        confidence=0.9,
                        technique_id=tid,
                        ips=[str(ip)],
                        explanation=f"{ip} tried to cover its tracks or weaken defenses: {_sample(grp['command'], 3)}.",
                        evidence=evidence_of(grp),
                        evidence_count=len(grp),
                        first_seen=first,
                        last_seen=last,
                        details={"commands": grp["command"].head(20).tolist()},
                        key=tid,
                    )
                )
        return findings


# --------------------------------------------------------------------------- proxy abuse


class ProxyAbuseRule(Rule):
    rule_id = "SSH_PROXY_ABUSE"
    name = "SSH tunnel / proxy abuse attempt"
    category = "proxy_abuse"
    techniques = ("T1090",)
    summary = (
        "direct-tcpip / tcpip-forward requests after login - trying to use the honeypot as a proxy "
        "(spam relays, credential stuffing via SOCKS). Always refused."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        fwd = ctx.of_type("ssh.forward_request")
        findings = []
        for ip, grp in fwd.groupby("src_ip"):
            dests = sorted({f"{h}:{p}" for h, p in zip(grp["dest_host"], grp["dest_port"], strict=True)})
            first, last = span(grp)
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="SSH tunnel / proxy abuse attempt",
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=0.95,
                    technique_id="T1090",
                    ips=[str(ip)],
                    explanation=(
                        f"{ip} asked the SSH server to forward {len(grp)} connection(s) to {', '.join(dests[:5])}. "
                        "The honeypot refused; the attempt shows the actor wanted to relay traffic through this host."
                    ),
                    evidence=evidence_of(grp),
                    evidence_count=len(grp),
                    first_seen=first,
                    last_seen=last,
                    details={"destinations": dests[:50]},
                )
            )
        return findings

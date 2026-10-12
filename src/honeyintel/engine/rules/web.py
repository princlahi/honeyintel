"""Web exploit probing (T1190): payload signatures and known-CVE probe paths.

Every HTTP request is turned into a "haystack" (URL-decoded path + query,
decoded body, header values) and matched against signature families. All
patterns are fixed, linear-time regular expressions written by us - attacker
input is only ever the *subject* of a match, never a pattern.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import pandas as pd

from honeyintel.engine.context import DetectionContext
from honeyintel.engine.findings import Finding, Severity, evidence_of, ramp, span
from honeyintel.engine.rules.base import Rule
from honeyintel.textutil import decode_deep, extract_urls, shorten


@dataclass(frozen=True)
class Signature:
    """A named detection pattern."""

    name: str
    family: str
    pattern: re.Pattern[str]
    cve: str | None = None
    description: str = ""


def _sig(name: str, family: str, pattern: str, cve: str | None = None, description: str = "") -> Signature:
    return Signature(name, family, re.compile(pattern, re.IGNORECASE), cve, description)


SIGNATURES: tuple[Signature, ...] = (
    # --- path traversal
    _sig("dotdot_sequence", "path_traversal", r"(?:\.\.[/\\]){2,}|(?:\.\.|%2e%2e)(?:%2f|%5c)"),
    _sig(
        "traversal_target", "path_traversal", r"/etc/(?:passwd|shadow)\b|\bwin\.ini\b|\bboot\.ini\b|/proc/self/environ"
    ),
    # --- SQL injection
    _sig("union_select", "sqli", r"\bunion\b[\s/*+()]+(?:all[\s/*+]+)?select\b"),
    _sig("tautology", "sqli", r"['\"]\s*(?:or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|\bor\s+1\s*=\s*1\b"),
    _sig("time_based", "sqli", r"\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\b"),
    _sig("schema_enum", "sqli", r"\binformation_schema\b|\bxp_cmdshell\b|\bload_file\s*\(|\binto\s+outfile\b"),
    # --- XSS
    _sig("script_tag", "xss", r"<\s*script\b|<\s*/\s*script\s*>"),
    _sig(
        "event_handler",
        "xss",
        r"<[^>]{0,80}\bon(?:error|load|mouseover|focus|click)\s*=|javascript\s*:|document\.cookie|\balert\s*\(",
    ),
    # --- command injection
    _sig(
        "shell_metachar_download",
        "command_injection",
        r"(?:[;|`&]|\$\(|\n)\s*(?:cd\s+/tmp|wget\s|curl\s|tftp\s|busybox\s|chmod\s|sh\s|bash\s|nc\s|rm\s+-rf|"
        r"echo\s|id\b|uname\b|cat\s+/etc/)",
    ),
    _sig("shellshock", "command_injection", r"\(\)\s*\{\s*:?\s*;?\s*\}\s*;", "CVE-2014-6271", "Bash Shellshock"),
    # --- code / expression injection
    _sig("php_code", "code_injection", r"<\?php|php://(?:input|filter)|allow_url_include|auto_prepend_file"),
    _sig(
        "php_functions",
        "code_injection",
        r"\b(?:base64_decode|eval|assert|system|passthru|shell_exec|call_user_func_array)\s*\(",
    ),
    _sig(
        "ognl",
        "code_injection",
        r"%\{\s*\(#|\$\{\s*\(#|@java\.lang\.Runtime@|#_memberAccess",
        "CVE-2017-5638",
        "Apache Struts OGNL injection",
    ),
    _sig("spring4shell", "code_injection", r"class\.module\.classLoader", "CVE-2022-22965", "Spring4Shell"),
)

# Known-CVE / product probe paths: (regex on decoded path+query, CVE or None, description)
CVE_PROBES: tuple[tuple[re.Pattern[str], str | None, str], ...] = tuple(
    (re.compile(p, re.IGNORECASE), cve, desc)
    for p, cve, desc in (
        (r"/vendor/phpunit/.*eval-stdin\.php", "CVE-2017-9841", "PHPUnit eval-stdin RCE"),
        (r"invokefunction|think\\app", "CVE-2018-20062", "ThinkPHP 5.x RCE"),
        (r"/GponForm/diag_Form", "CVE-2018-10562", "Dasan GPON router command injection"),
        (r"/HNAP1", "CVE-2015-2051", "D-Link HNAP SOAPAction command injection"),
        (r"/remote/fgt_lang\?lang=", "CVE-2018-13379", "Fortinet FortiOS SSL-VPN path traversal"),
        (r"/\+CSCOE\+/", "CVE-2020-3452", "Cisco ASA/FTD web services probe"),
        (r"/tmui/login\.jsp/\.\.;", "CVE-2020-5902", "F5 BIG-IP TMUI RCE"),
        (r"/mgmt/tm/util/bash", "CVE-2022-1388", "F5 BIG-IP iControl REST auth bypass"),
        (r"/actuator/gateway/routes", "CVE-2022-22947", "Spring Cloud Gateway code injection"),
        (r"/_ignition/execute-solution", "CVE-2021-3129", "Laravel Ignition RCE"),
        (r"/cgi-bin/(?:\.%2e|%2e%2e|\.\.)/", "CVE-2021-41773", "Apache HTTP Server 2.4.49 path traversal / RCE"),
        (r"/console/css/(?:%2e|%252e)", "CVE-2020-14882", "Oracle WebLogic console RCE"),
        (r"/wls-wsat/CoordinatorPortType", "CVE-2017-10271", "Oracle WebLogic WLS-WSAT RCE"),
        (r"/ui/vropspluginui/rest/services/uploadova", "CVE-2021-21972", "VMware vCenter vROps plugin RCE"),
        (r"/catalog-portal/ui/oauth/verify", "CVE-2022-22954", "VMware Workspace ONE template injection"),
        (r"/autodiscover/autodiscover\.json\?.*@", "CVE-2021-34473", "Microsoft Exchange ProxyShell"),
        (r"^/\$\{", "CVE-2022-26134", "Atlassian Confluence OGNL injection"),
        (r"/api/jsonws/invoke", "CVE-2020-7961", "Liferay Portal deserialization RCE"),
        (r"/vpn/\.\./vpns/", "CVE-2019-19781", "Citrix ADC path traversal"),
        (r"/ctrlt/DeviceUpgrade_1", "CVE-2017-17215", "Huawei HG532 router RCE"),
        (r"/picsdesc\.xml|NewInternalClient", "CVE-2014-8361", "Realtek SDK miniigd UPnP RCE"),
        (r"/SDK/webLanguage", "CVE-2021-36260", "Hikvision camera command injection"),
        (r"/wp-file-manager/lib/php/connector\.minimal\.php", "CVE-2020-25213", "WordPress File Manager RCE"),
        (r"/setup\.cgi\?.*cmd=", None, "Netgear DGN setup.cgi command execution"),
        (r"/shell\?.*(?:cd|wget|busybox)", None, "MVPower/JAWS DVR shell command execution"),
        (r"/boaform/admin/formLogin", None, "Boa web server (GPON/IoT) default-credential login"),
        (r"/containers/json|/v1\.\d+/containers/create", None, "Exposed Docker Engine API"),
        (r"/solr/admin/(?:cores|info)", None, "Apache Solr admin API probe"),
    )
)

FAMILIES: dict[str, tuple[str, Severity, float]] = {
    # family -> (title, severity, base confidence)
    "log4shell": ("Log4Shell (CVE-2021-44228) exploitation attempt", Severity.HIGH, 0.95),
    "cve_probe": ("Known-vulnerability exploitation probe", Severity.HIGH, 0.85),
    "command_injection": ("OS command injection attempt", Severity.HIGH, 0.7),
    "code_injection": ("Code / expression injection attempt", Severity.HIGH, 0.7),
    "sqli": ("SQL injection probing", Severity.MEDIUM, 0.6),
    "path_traversal": ("Path traversal probing", Severity.MEDIUM, 0.65),
    "xss": ("Cross-site scripting (XSS) probing", Severity.LOW, 0.6),
}

_LOOKUP = re.compile(r"\$\{([^${}]{0,80})\}")


def _reduce_lookup(match: re.Match[str]) -> str:
    inner = match.group(1)
    if inner.strip().startswith("jndi"):
        return match.group(0)  # keep the payload lookup itself
    if ":-" in inner:  # ${env:X:-j} / ${::-j}  -> default value
        value = inner.rsplit(":-", 1)[1]
    elif ":" in inner:  # ${lower:j} / ${date:'j'} -> argument
        value = inner.split(":", 1)[1]
    else:
        value = inner
    return value.strip("'\"")


def deobfuscate_log4j(text: str) -> str:
    """Collapse Log4j nested lookups: ``${${lower:j}ndi:...}`` -> ``${jndi:...}``."""
    current = text.lower()
    for _ in range(16):
        reduced = _LOOKUP.sub(_reduce_lookup, current)
        if reduced == current:
            break
        current = reduced
    return current


def is_log4shell(text: str) -> bool:
    """True if ``text`` contains a (possibly obfuscated) JNDI lookup."""
    if "${" not in text:
        return False
    return bool(re.search(r"\$\{\s*jndi\s*:\s*(?:ldaps?|rmi|dns|iiop|corba|nds|nis|https?)", deobfuscate_log4j(text)))


def request_haystack(row: pd.Series) -> str:
    """Decoded, searchable text of one HTTP request."""
    headers = row.get("http_headers") or {}
    header_text = " ".join(f"{k}: {v}" for k, v in headers.items() if k not in ("host",))
    target = f"{row.get('http_path') or ''}?{row.get('http_query') or ''}"
    return "\n".join((decode_deep(target), decode_deep(str(row.get("http_body") or "")), decode_deep(header_text)))


def match_request(row: pd.Series) -> list[tuple[str, str, str | None, str]]:
    """Return ``(family, signature, cve, description)`` matches for one request."""
    hay = request_haystack(row)
    hits: list[tuple[str, str, str | None, str]] = []
    if is_log4shell(hay):
        hits.append(("log4shell", "jndi_lookup", "CVE-2021-44228", "Apache Log4j JNDI lookup injection"))
    target = decode_deep(f"{row.get('http_path') or ''}?{row.get('http_query') or ''}")
    for pattern, cve, desc in CVE_PROBES:
        if pattern.search(target) or (desc.startswith("Realtek") and pattern.search(hay)):
            hits.append(("cve_probe", desc, cve, desc))
    for sig in SIGNATURES:
        if sig.pattern.search(hay):
            hits.append((sig.family, sig.name, sig.cve, sig.description))
    return hits


class WebExploitRule(Rule):
    rule_id = "WEB_EXPLOIT"
    name = "Web exploit probing"
    category = "web_exploit"
    techniques = ("T1190",)
    summary = (
        "Exploit payloads in HTTP requests: Log4Shell (incl. obfuscated lookups), known-CVE probe paths "
        "(PHPUnit, ThinkPHP, GPON, F5, Fortinet, Confluence...), command/code injection, SQLi, path "
        "traversal and XSS strings. One finding per IP and attack family."
    )

    def run(self, ctx: DetectionContext) -> list[Finding]:
        http = ctx.http
        if http.empty:
            return []
        records = []
        for _, row in http.iterrows():
            for family, sig, cve, desc in match_request(row):
                records.append({"idx": row.name, "family": family, "signature": sig, "cve": cve, "desc": desc})
        if not records:
            return []
        hits = pd.DataFrame(records)
        merged = hits.join(http[["event_id", "ts", "src_ip", "http_path", "http_query", "url_list"]], on="idx")
        findings = []
        for (ip, family), grp in merged.groupby(["src_ip", "family"]):
            title, severity, base = FAMILIES[str(family)]
            sigs = sorted(grp["signature"].unique())
            cves = sorted(set(grp["cve"].dropna().unique()))
            requests = grp.drop_duplicates("event_id")
            urls = sorted({u for lst in requests["url_list"] for u in (lst or [])})
            first, last = span(requests)
            sample = shorten(f"{requests.iloc[0]['http_path']}?{requests.iloc[0]['http_query']}".rstrip("?"), 140)
            what = ", ".join(sorted(grp["desc"].unique())) if family == "cve_probe" else ", ".join(sigs)
            explanation = (
                f"{ip} sent {len(requests)} request(s) matching {title.lower()} signatures ({what}). "
                f"Example: {sample}."
                + (f" CVEs targeted: {', '.join(cves)}." if cves else "")
                + (f" Embedded payload URLs (recorded, never fetched): {', '.join(urls[:3])}." if urls else "")
            )
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=title,
                    category=self.category,
                    severity=severity,
                    confidence=base + (1 - base) * (0.5 * ramp(len(sigs), 1, 3) + 0.5 * ramp(len(requests), 1, 10)),
                    technique_id="T1190",
                    ips=[str(ip)],
                    explanation=explanation,
                    evidence=evidence_of(requests),
                    evidence_count=len(requests),
                    first_seen=first,
                    last_seen=last,
                    details={"family": family, "signatures": sigs, "cves": cves, "payload_urls": urls[:20]},
                    key=str(family),
                )
            )
        return findings


def payload_urls_in(text: str) -> list[str]:
    """URLs embedded in an exploit payload (helper for reports)."""
    return extract_urls(decode_deep(text))

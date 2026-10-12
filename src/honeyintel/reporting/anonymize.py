"""IP anonymisation for reports, exports and dashboard screenshots meant for sharing.

Modes:

* ``mask`` - IPv4 keeps the first three octets (``203.0.113.x``); IPv6 keeps
  the /48 prefix (``2001:db8:1::x``). Readable, preserves network locality.
* ``hash`` - keyed HMAC-SHA256 pseudonym (``ip-3fa2c19be0``): consistent
  across a report so one attacker stays one row, but not reversible without
  the salt. Set ``reporting.anonymize_salt`` to a private random value.

Collected IP addresses are personal data under GDPR and similar laws; mask
them before publishing anything.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from collections.abc import Callable

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


def mask_ip(ip: str) -> str:
    """Mask the host part of an IP (last IPv4 octet / everything after the IPv6 /48)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv4Address):
        return ".".join(str(addr).split(".")[:3]) + ".x"
    hextets = addr.exploded.split(":")[:3]
    return ":".join(h.lstrip("0") or "0" for h in hextets) + "::x"


def hash_ip(ip: str, salt: str) -> str:
    """Keyed pseudonym for an IP."""
    digest = hmac.new(salt.encode() or b"honeyintel", ip.encode(), hashlib.sha256).hexdigest()
    return f"ip-{digest[:10]}"


def make_anonymizer(mode: str = "mask", salt: str = "") -> Callable[[str], str]:
    """Return a function that anonymises one IP string (non-IPs are returned unchanged)."""
    if mode == "hash":

        def anon(ip: str) -> str:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                return ip
            return hash_ip(ip, salt)

        return anon
    return mask_ip


def anonymize_text(text: str, anon: Callable[[str], str]) -> str:
    """Replace every IPv4/IPv6 address inside free text (explanations, URLs, commands)."""
    if not text:
        return text

    def v4(m: re.Match[str]) -> str:
        try:
            ipaddress.IPv4Address(m.group(0))
        except ValueError:
            return m.group(0)
        return anon(m.group(0))

    def v6(m: re.Match[str]) -> str:
        candidate = m.group(0)
        if candidate.count(":") < 2:
            return candidate
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            return candidate
        return anon(candidate)

    return _IPV6_RE.sub(v6, _IPV4_RE.sub(v4, text))

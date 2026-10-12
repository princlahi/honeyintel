"""HASSH client fingerprinting.

HASSH (Salesforce, 2018) fingerprints an SSH client implementation from the
algorithm lists in its ``SSH_MSG_KEXINIT``::

    hassh = md5("<kex_algorithms>;<encryption_c2s>;<mac_c2s>;<compression_c2s>")

Because the lists depend on the SSH library and its configuration - not on the
source IP - the same botnet tooling produces the same HASSH across thousands
of compromised hosts.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

SSH_MSG_KEXINIT = 20
_MAX_NAMELIST = 16_384


@dataclass(frozen=True)
class KexInit:
    """Parsed name-lists of an SSH_MSG_KEXINIT payload."""

    kex_algorithms: str
    server_host_key_algorithms: str
    encryption_c2s: str
    encryption_s2c: str
    mac_c2s: str
    mac_s2c: str
    compression_c2s: str
    compression_s2c: str

    @property
    def hassh_algorithms(self) -> str:
        return ";".join((self.kex_algorithms, self.encryption_c2s, self.mac_c2s, self.compression_c2s))

    @property
    def hassh(self) -> str:
        return hassh_from_algorithms(self.hassh_algorithms)


def hassh_from_algorithms(algorithms: str) -> str:
    """MD5 of the HASSH algorithm string (MD5 is mandated by the HASSH spec)."""
    return hashlib.md5(algorithms.encode("ascii", "replace"), usedforsecurity=False).hexdigest()


def _parse(payload: bytes, offset: int) -> KexInit:
    offset += 16  # cookie
    lists: list[str] = []
    for _ in range(8):
        if offset + 4 > len(payload):
            raise ValueError("truncated KEXINIT")
        (length,) = struct.unpack_from(">I", payload, offset)
        offset += 4
        if length > _MAX_NAMELIST or offset + length > len(payload):
            raise ValueError("invalid name-list length")
        raw = payload[offset : offset + length]
        if any(b < 0x20 or b > 0x7E for b in raw):
            raise ValueError("non-printable name-list")
        lists.append(raw.decode("ascii"))
        offset += length
    return KexInit(*lists)


def parse_kexinit(payload: bytes) -> KexInit:
    """Parse a KEXINIT payload, with or without the leading message-type byte.

    Raises:
        ValueError: if the payload is not a well-formed KEXINIT.
    """
    if payload[:1] == bytes([SSH_MSG_KEXINIT]):
        try:
            return _parse(payload, 1)
        except ValueError:
            pass
    return _parse(payload, 0)


def build_kexinit(kex: str, enc: str, mac: str, comp: str = "none", host_key: str = "ssh-ed25519") -> bytes:
    """Build a client KEXINIT payload (used by tests and the simulator)."""

    def namelist(value: str) -> bytes:
        data = value.encode("ascii")
        return struct.pack(">I", len(data)) + data

    body = bytes([SSH_MSG_KEXINIT]) + b"\x00" * 16
    for value in (kex, host_key, enc, enc, mac, mac, comp, comp, "", ""):
        body += namelist(value)
    return body + b"\x00" + b"\x00\x00\x00\x00"

"""IP enrichment: GeoIP / ASN (offline MaxMind GeoLite2 or DB-IP Lite), reverse DNS, hosting tags.

Providers are tried in order and every one is optional:

1. **GeoIP databases** (``.mmdb``) in ``engine.enrichment.geoip_dir``: MaxMind GeoLite2
   (``GeoLite2-City.mmdb`` or ``GeoLite2-Country.mmdb`` and ``GeoLite2-ASN.mmdb``, free account
   needed) or DB-IP Lite (``dbip-city-lite-YYYY-MM.mmdb`` and ``dbip-asn-lite-YYYY-MM.mmdb``, no
   account; the newest month wins). GeoLite2 is preferred when both are present. Read with
   :mod:`maxminddb` - fully offline, no API calls.
2. **Static JSON** (``engine.enrichment.static_geo_file``): ``{ip: {...}}``;
   used by demo mode (synthetic geo data) and for manual overrides.
3. Nothing: fields stay empty and everything else keeps working.

Reverse DNS is **off by default**: a PTR query for an attacker's IP can be
answered by a DNS server the attacker controls, which tells them they are
being looked at. Enable it deliberately (``rdns_enabled: true``).
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import socket
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Engine

from honeyintel.config import AppConfig, EnrichmentConfig
from honeyintel.engine.db import EventRow, IPInfoRow, with_retry
from honeyintel.logutil import get_logger

log = get_logger(__name__)

# Well-known cloud / hosting / VPS autonomous systems. Traffic from these is
# usually rented infrastructure (or compromised servers), not home users.
HOSTING_ASNS: dict[int, str] = {
    16509: "Amazon AWS",
    14618: "Amazon AWS",
    8987: "Amazon AWS",
    15169: "Google Cloud",
    396982: "Google Cloud",
    19527: "Google Cloud",
    8075: "Microsoft Azure",
    8068: "Microsoft Azure",
    14061: "DigitalOcean",
    16276: "OVH",
    24940: "Hetzner",
    213230: "Hetzner",
    63949: "Akamai/Linode",
    20473: "Vultr (Choopa)",
    51167: "Contabo",
    12876: "Scaleway",
    31898: "Oracle Cloud",
    45102: "Alibaba Cloud",
    37963: "Alibaba Cloud",
    132203: "Tencent Cloud",
    45090: "Tencent Cloud",
    60781: "Leaseweb",
    28753: "Leaseweb",
    9009: "M247",
    36352: "ColoCrossing",
    53667: "FranTech/BuyVM",
    202425: "IP Volume",
    211252: "Delis",
    197540: "netcup",
    39572: "Advanced Hosters",
    49981: "WorldStream",
    62240: "Clouvider",
    135377: "UCloud",
    136907: "Huawei Cloud",
    55990: "Huawei Cloud",
}
HOSTING_KEYWORDS = ("hosting", "cloud", "datacenter", "data center", "server", "vps", "colo", "dedicated")


@dataclass
class IPInfo:
    """Enrichment result for one IP."""

    ip: str
    country_code: str | None = None
    country: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    asn: int | None = None
    as_org: str | None = None
    rdns: str | None = None
    is_hosting: bool = False
    hosting_provider: str | None = None
    source: str = "none"


def classify_hosting(asn: int | None, org: str | None) -> tuple[bool, str | None]:
    """Tag cloud/hosting networks by ASN, falling back to keywords in the AS name."""
    if asn is not None and asn in HOSTING_ASNS:
        return True, HOSTING_ASNS[asn]
    lowered = (org or "").lower()
    if any(k in lowered for k in HOSTING_KEYWORDS):
        return True, org
    return False, None


# (file name or glob, vendor) in order of preference. DB-IP publishes one file per month
# (dbip-city-lite-2026-10.mmdb); sorting newest first picks the latest that opens.
_CITY_DBS = (
    ("GeoLite2-City.mmdb", "maxmind"),
    ("GeoLite2-Country.mmdb", "maxmind"),
    ("dbip-city-lite*.mmdb", "dbip"),
    ("dbip-country-lite*.mmdb", "dbip"),
)
_ASN_DBS = (("GeoLite2-ASN.mmdb", "maxmind"), ("dbip-asn-lite*.mmdb", "dbip"))

# Credit lines the data licences require wherever the data is shown.
GEO_CREDITS = {
    "maxmind": "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com",
    "dbip": "IP geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0",
}


def geo_attribution(sources: Iterable[str | None]) -> list[str]:
    """Credit lines for the GeoIP vendors named in ``ip_info.source`` values (e.g. ``"dbip+static"``)."""
    used = {part for source in sources if source for part in source.split("+")}
    return [line for vendor, line in GEO_CREDITS.items() if vendor in used]


class MaxMindProvider:
    """Offline ``.mmdb`` lookups (GeoLite2 or DB-IP Lite); silently disabled if databases or library are missing."""

    def __init__(self, directory: Path) -> None:
        self.city = self.asn = None
        self.vendors: list[str] = []
        try:
            import maxminddb
        except ImportError:  # pragma: no cover - maxminddb is an engine dependency
            log.info("maxminddb not installed; GeoIP disabled")
            return
        self.city = self._open_first(maxminddb, directory, _CITY_DBS, "GeoIP")
        self.asn = self._open_first(maxminddb, directory, _ASN_DBS, "ASN")
        if self.city is None and self.asn is None:
            log.info("no GeoIP databases found; continuing without GeoIP", extra={"dir": str(directory)})

    def _open_first(self, maxminddb: Any, directory: Path, candidates: tuple[tuple[str, str], ...], what: str) -> Any:
        for pattern, vendor in candidates:
            for path in sorted(directory.glob(pattern), reverse=True):
                try:
                    db = maxminddb.open_database(str(path))
                except (OSError, ValueError) as exc:
                    log.warning(f"cannot open {what} database", extra={"file": str(path), "error": str(exc)})
                    continue
                if vendor not in self.vendors:
                    self.vendors.append(vendor)
                return db
        return None

    @property
    def available(self) -> bool:
        return self.city is not None or self.asn is not None

    @property
    def source(self) -> str:
        """Vendor tag stored in ``ip_info.source``: ``maxmind``, ``dbip`` or both."""
        return "+".join(self.vendors) or "maxmind"

    def lookup(self, ip: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        try:
            if self.city is not None:
                rec = self.city.get(ip) or {}
                country = rec.get("country") or rec.get("registered_country") or {}
                out["country_code"] = country.get("iso_code")
                out["country"] = (country.get("names") or {}).get("en")
                out["city"] = ((rec.get("city") or {}).get("names") or {}).get("en")
                loc = rec.get("location") or {}
                out["latitude"], out["longitude"] = loc.get("latitude"), loc.get("longitude")
            if self.asn is not None:
                rec = self.asn.get(ip) or {}
                out["asn"] = rec.get("autonomous_system_number")
                out["as_org"] = rec.get("autonomous_system_organization")
        except (ValueError, TypeError) as exc:
            log.debug("geoip lookup failed", extra={"ip": ip, "error": str(exc)})
        return {k: v for k, v in out.items() if v is not None}

    def close(self) -> None:
        for db in (self.city, self.asn):
            if db is not None:
                db.close()


class StaticProvider:
    """IP -> attributes from a JSON file (demo data / manual overrides)."""

    def __init__(self, path: Path | None) -> None:
        self.data: dict[str, dict[str, Any]] = {}
        if path is None:
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            log.warning("cannot load static geo file", extra={"file": str(path), "error": str(exc)})
            return
        self.data = {k: v for k, v in raw.items() if isinstance(v, dict) and not k.startswith("_")}

    def lookup(self, ip: str) -> dict[str, Any]:
        return dict(self.data.get(ip, {}))


def reverse_dns(ip: str, timeout: float) -> str | None:
    """PTR lookup with a hard timeout; never raises."""
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(socket.gethostbyaddr, ip)
        return str(future.result(timeout=timeout)[0])
    except (concurrent.futures.TimeoutError, OSError, ValueError):
        return None
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


class Enricher:
    """Chain of enrichment providers."""

    _FIELDS = ("country_code", "country", "city", "latitude", "longitude", "asn", "as_org")

    def __init__(self, cfg: EnrichmentConfig, base_dir: Path) -> None:
        self.cfg = cfg
        geo_dir = Path(cfg.geoip_dir) if Path(cfg.geoip_dir).is_absolute() else base_dir / cfg.geoip_dir
        self.maxmind = MaxMindProvider(geo_dir)
        static = None
        if cfg.static_geo_file:
            static = Path(cfg.static_geo_file)
            static = static if static.is_absolute() else base_dir / static
        self.static = StaticProvider(static)
        self.rdns_budget = cfg.rdns_max_lookups if cfg.rdns_enabled else 0

    def lookup(self, ip: str) -> IPInfo:
        info = IPInfo(ip=ip)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return info
        sources = []
        if self.maxmind.available and addr.is_global:
            data = self.maxmind.lookup(ip)
            if data:
                sources.append(self.maxmind.source)
                for k in self._FIELDS:
                    if k in data:
                        setattr(info, k, data[k])
        data = self.static.lookup(ip)
        if data:
            sources.append("static")
            for k in (*self._FIELDS, "rdns"):
                if data.get(k) is not None:
                    setattr(info, k, data[k])
        if self.rdns_budget > 0 and info.rdns is None and addr.is_global:
            self.rdns_budget -= 1
            info.rdns = reverse_dns(ip, self.cfg.rdns_timeout_s)
            if info.rdns:
                sources.append("rdns")
        if info.asn is not None:
            try:
                info.asn = int(info.asn)
            except (TypeError, ValueError):
                info.asn = None
        info.is_hosting, info.hosting_provider = classify_hosting(info.asn, info.as_org)
        if not addr.is_global and not sources:
            info.country = "Private/Reserved"
        info.source = "+".join(sources) or "none"
        return info

    def close(self) -> None:
        self.maxmind.close()


def enrich_all(engine: Engine, cfg: AppConfig, force: bool = False) -> int:
    """Enrich IPs that are new or older than ``refresh_days``. Returns the number enriched."""
    ecfg = cfg.engine.enrichment
    cutoff = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=ecfg.refresh_days)
    with engine.connect() as conn:
        ips = {r[0] for r in conn.execute(select(EventRow.src_ip).distinct())}
        recent = (
            []
            if force
            else conn.execute(select(IPInfoRow.ip, IPInfoRow.source).where(IPInfoRow.enriched_at >= cutoff)).all()
        )
    enricher = Enricher(ecfg, Path(cfg.data_dir))
    # IPs cached without any data are retried as soon as a GeoIP database is available
    # (e.g. GeoLite2 files added after the first run), instead of waiting refresh_days.
    retry_empty = enricher.maxmind.available
    fresh = {ip for ip, source in recent if not (retry_empty and source == "none")}
    todo = sorted(ips - fresh)
    if not todo:
        enricher.close()
        return 0
    now = datetime.now(UTC).replace(tzinfo=None)
    try:
        rows = [asdict(enricher.lookup(ip)) | {"enriched_at": now} for ip in todo]
    finally:
        enricher.close()

    def write() -> None:
        with engine.begin() as conn:
            for start in range(0, len(rows), 2000):
                chunk = rows[start : start + 2000]
                stmt = sqlite_insert(IPInfoRow)
                stmt = stmt.on_conflict_do_update(
                    index_elements=["ip"],
                    set_={c: getattr(stmt.excluded, c) for c in rows[0] if c != "ip"},
                )
                conn.execute(stmt, chunk)

    with_retry(write, cfg.engine.lock_retries, cfg.engine.lock_base_delay_s)
    log.info("enrichment finished", extra={"ips": len(rows)})
    return len(rows)

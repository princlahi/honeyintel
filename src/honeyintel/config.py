"""Typed configuration with sensible defaults, loaded from YAML.

Resolution order:

1. ``--config PATH`` on the command line,
2. the ``HONEYINTEL_CONFIG`` environment variable,
3. ``./honeyintel.yaml`` if it exists,
4. built-in defaults.

``HONEYINTEL_DATA_DIR`` (or ``--data-dir``) overrides ``data_dir``. All other
relative paths in the configuration are resolved against ``data_dir``.

Unknown keys are rejected so that typos fail loudly instead of silently
falling back to defaults.
"""

from __future__ import annotations

import dataclasses
import os
import types
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Union, get_args, get_origin, get_type_hints

import yaml


class ConfigError(ValueError):
    """Raised for invalid configuration files or values."""


# --------------------------------------------------------------------------- sensors


@dataclass
class LimitsConfig:
    """Connection and rate limits applied by every sensor."""

    max_connections: int = 512
    max_connections_per_ip: int = 8
    conn_rate_per_ip: float = 1.0
    conn_burst_per_ip: int = 30
    max_tracked_ips: int = 50_000
    ratelimit_log_interval_s: float = 60.0


@dataclass
class ShellConfig:
    """Fake shell persona and resource caps."""

    hostname: str = "web-prod-03"
    os_pretty_name: str = "Ubuntu 22.04.4 LTS"
    kernel: str = "5.15.0-105-generic"
    arch: str = "x86_64"
    cpu_model: str = "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz"
    cpu_count: int = 2
    mem_total_kb: int = 4_030_464
    max_line_length: int = 4096
    max_commands: int = 300
    idle_timeout_s: float = 180.0
    max_session_s: float = 1200.0
    max_output_bytes: int = 65_536
    max_fs_bytes: int = 262_144


@dataclass
class SSHConfig:
    """Fake SSH service."""

    enabled: bool = True
    bind: str = "0.0.0.0"
    port: int = 2222
    advertised_port: int | None = None
    server_version: str = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
    login_timeout_s: float = 60.0
    max_auth_attempts: int = 6
    login_success_rate: float = 0.05
    min_failed_before_success: int = 2
    accepted_credentials: list[str] = field(default_factory=list)


@dataclass
class HTTPConfig:
    """Fake HTTP service."""

    enabled: bool = True
    bind: str = "0.0.0.0"
    port: int = 8080
    advertised_port: int | None = None
    server_header: str = "Apache/2.4.52 (Ubuntu)"
    site_title: str = "Acme Logistics - Partner Portal"
    max_header_bytes: int = 16_384
    max_headers: int = 100
    max_body_bytes: int = 65_536
    read_timeout_s: float = 15.0
    honeytoken_password: str | None = None


@dataclass
class TelnetConfig:
    """Fake Telnet service (shares the fake shell engine)."""

    enabled: bool = True
    bind: str = "0.0.0.0"
    port: int = 2323
    advertised_port: int | None = None
    banner: str = "Ubuntu 22.04.4 LTS"
    login_timeout_s: float = 60.0
    max_auth_attempts: int = 3
    login_success_rate: float = 0.1
    min_failed_before_success: int = 1
    accepted_credentials: list[str] = field(default_factory=list)


@dataclass
class SensorsConfig:
    """Settings shared by all sensors."""

    sensor_id: str = "hp-01"
    log_dir: str = "logs"
    state_dir: str = "state"
    payload_dir: str = "payloads"
    capture_payloads: bool = True
    payload_max_bytes: int = 1_048_576
    payload_total_max_bytes: int = 268_435_456
    rotate_max_bytes: int = 104_857_600
    rotate_keep: int = 20
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    shell: ShellConfig = field(default_factory=ShellConfig)
    ssh: SSHConfig = field(default_factory=SSHConfig)
    http: HTTPConfig = field(default_factory=HTTPConfig)
    telnet: TelnetConfig = field(default_factory=TelnetConfig)


# --------------------------------------------------------------------------- engine


@dataclass
class EnrichmentConfig:
    """GeoIP / ASN / reverse DNS enrichment."""

    geoip_dir: str = "geoip"
    static_geo_file: str | None = None
    rdns_enabled: bool = False
    rdns_timeout_s: float = 2.0
    rdns_max_lookups: int = 500
    refresh_days: int = 30


@dataclass
class RulesConfig:
    """Thresholds for rule-based detections."""

    bruteforce_min_attempts: int = 10
    stuffing_min_usernames: int = 8
    stuffing_min_passwords: int = 8
    stuffing_max_passwords_per_user: float = 2.0
    spraying_min_usernames: int = 8
    spraying_max_password_ratio: float = 0.34
    distributed_spray_min_usernames: int = 10
    distributed_spray_min_ips: int = 3
    scan_min_ports: int = 3
    scan_min_empty_connections: int = 3
    web_scan_min_paths: int = 15
    web_scan_min_error_ratio: float = 0.6
    hassh_campaign_min_ips: int = 5
    bot_wordlist_min_matches: int = 4
    extra_fingerprints_file: str | None = None


@dataclass
class MLConfig:
    """Isolation Forest anomaly detection and behavioural clustering."""

    enabled: bool = True
    contamination: float = 0.05
    min_samples: int = 20
    random_state: int = 42
    n_estimators: int = 200
    clustering: str = "hdbscan"
    min_cluster_size: int = 4
    dbscan_eps: float = 1.2


@dataclass
class EngineConfig:
    """Ingestion and analysis engine."""

    db_path: str = "honeyintel.db"
    ingest_batch_size: int = 2000
    max_line_bytes: int = 1_048_576
    quarantine_dir: str = "quarantine"
    quarantine_max_bytes: int = 10_485_760
    session_gap_minutes: float = 30.0
    lock_retries: int = 8
    lock_base_delay_s: float = 0.25
    enrichment: EnrichmentConfig = field(default_factory=EnrichmentConfig)
    rules: RulesConfig = field(default_factory=RulesConfig)
    ml: MLConfig = field(default_factory=MLConfig)


# --------------------------------------------------------------------------- output


@dataclass
class ReportingConfig:
    """HTML / Markdown threat reports and IOC exports."""

    out_dir: str = "reports"
    organization: str = "Independent honeypot research"
    anonymize: bool = False
    anonymize_mode: str = "mask"
    anonymize_salt: str = ""
    top_n: int = 10


@dataclass
class DashboardConfig:
    """Streamlit dashboard. Bound to localhost; reach it through an SSH tunnel."""

    bind: str = "127.0.0.1"
    port: int = 8501
    theme: str = "light"


@dataclass
class AppConfig:
    """Root configuration object."""

    data_dir: str = "./data"
    log_level: str = "INFO"
    log_format: str = "text"
    sensors: SensorsConfig = field(default_factory=SensorsConfig)
    engine: EngineConfig = field(default_factory=EngineConfig)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)

    def resolve(self, value: str | os.PathLike[str]) -> Path:
        """Resolve a (possibly relative) path against :attr:`data_dir`."""
        path = Path(value).expanduser()
        if path.is_absolute():
            return path
        return Path(self.data_dir).expanduser() / path

    @property
    def db_path(self) -> Path:
        """Absolute path of the SQLite database."""
        return self.resolve(self.engine.db_path)

    @property
    def log_dir(self) -> Path:
        """Directory where sensors write JSON Lines events."""
        return self.resolve(self.sensors.log_dir)

    def to_dict(self) -> dict[str, Any]:
        """Return the configuration as plain nested dictionaries."""
        return dataclasses.asdict(self)


# --------------------------------------------------------------------------- loading

_SCALARS: tuple[type, ...] = (str, int, float, bool)


def _coerce(value: Any, annotation: Any, where: str) -> Any:
    """Coerce ``value`` to ``annotation`` (scalars, Optional, list, dataclass)."""
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType):
        args = [a for a in get_args(annotation) if a is not type(None)]
        if value is None:
            return None
        if len(args) == 1:
            return _coerce(value, args[0], where)
        raise ConfigError(f"{where}: unsupported union type")  # pragma: no cover
    if origin is list:
        (item_type,) = get_args(annotation) or (Any,)
        if value is None:
            return []
        if not isinstance(value, list):
            raise ConfigError(f"{where}: expected a list, got {type(value).__name__}")
        return [_coerce(v, item_type, f"{where}[{i}]") for i, v in enumerate(value)]
    if dataclasses.is_dataclass(annotation) and isinstance(annotation, type):
        if value is None:
            return annotation()
        if not isinstance(value, dict):
            raise ConfigError(f"{where}: expected a mapping, got {type(value).__name__}")
        return _build(annotation, value, where)
    if annotation is Any:
        return value
    if annotation is bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in {"true", "yes", "1", "on"}:
            return True
        if isinstance(value, str) and value.lower() in {"false", "no", "0", "off"}:
            return False
        raise ConfigError(f"{where}: expected a boolean, got {value!r}")
    if annotation in (int, float):
        if isinstance(value, bool):
            raise ConfigError(f"{where}: expected a number, got a boolean")
        try:
            number = annotation(value)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{where}: expected {annotation.__name__}, got {value!r}") from exc
        if annotation is int and isinstance(value, float) and not value.is_integer():
            raise ConfigError(f"{where}: expected an integer, got {value!r}")
        return number
    if annotation is str:
        if isinstance(value, (dict, list)):
            raise ConfigError(f"{where}: expected a string")
        return str(value)
    raise ConfigError(f"{where}: unsupported type {annotation!r}")  # pragma: no cover


def _build(cls: type[Any], data: dict[str, Any], where: str) -> Any:
    hints = get_type_hints(cls)
    names = {f.name for f in dataclasses.fields(cls)}
    unknown = sorted(set(data) - names)
    if unknown:
        raise ConfigError(f"{where or 'config'}: unknown key(s): {', '.join(unknown)}")
    kwargs = {name: _coerce(value, hints[name], f"{where}.{name}" if where else name) for name, value in data.items()}
    return cls(**kwargs)


def _validate(cfg: AppConfig) -> None:
    """Range checks that type coercion cannot express."""
    checks: list[tuple[bool, str]] = [
        (0.0 <= cfg.sensors.ssh.login_success_rate <= 1.0, "sensors.ssh.login_success_rate"),
        (
            0.0 <= cfg.sensors.telnet.login_success_rate <= 1.0,
            "sensors.telnet.login_success_rate",
        ),
        (0.0 < cfg.engine.ml.contamination < 0.5, "engine.ml.contamination"),
        (cfg.engine.ml.clustering in {"hdbscan", "dbscan"}, "engine.ml.clustering"),
        (cfg.reporting.anonymize_mode in {"mask", "hash"}, "reporting.anonymize_mode"),
        (cfg.log_format in {"text", "json"}, "log_format"),
        (cfg.dashboard.theme in {"light", "dark"}, "dashboard.theme"),
        (cfg.engine.ingest_batch_size > 0, "engine.ingest_batch_size"),
        (cfg.sensors.limits.max_connections > 0, "sensors.limits.max_connections"),
        (cfg.sensors.limits.max_connections_per_ip > 0, "sensors.limits.max_connections_per_ip"),
        (cfg.sensors.limits.conn_rate_per_ip > 0, "sensors.limits.conn_rate_per_ip"),
        (cfg.engine.session_gap_minutes > 0, "engine.session_gap_minutes"),
    ]
    for port_owner in (cfg.sensors.ssh, cfg.sensors.http, cfg.sensors.telnet):
        checks.append((0 <= port_owner.port <= 65535, f"{type(port_owner).__name__}.port"))
    for cred in cfg.sensors.ssh.accepted_credentials + cfg.sensors.telnet.accepted_credentials:
        checks.append((":" in cred, f"accepted_credentials entry {cred!r} must be 'user:pass'"))
    bad = [name for ok, name in checks if not ok]
    if bad:
        raise ConfigError("invalid value(s): " + ", ".join(bad))


def config_from_dict(data: dict[str, Any] | None) -> AppConfig:
    """Build and validate an :class:`AppConfig` from a nested dictionary."""
    cfg = _build(AppConfig, data or {}, "")
    _validate(cfg)
    return typing.cast(AppConfig, cfg)


def load_config(path: str | os.PathLike[str] | None = None, data_dir: str | None = None) -> AppConfig:
    """Load configuration from YAML (see module docstring for resolution order).

    Args:
        path: explicit configuration file.
        data_dir: override for :attr:`AppConfig.data_dir`.

    Raises:
        ConfigError: if the file is unreadable, not valid YAML or has invalid values.
    """
    candidate = path or os.environ.get("HONEYINTEL_CONFIG")
    if candidate is None and Path("honeyintel.yaml").is_file():
        candidate = "honeyintel.yaml"
    data: dict[str, Any] = {}
    if candidate:
        try:
            text = Path(candidate).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read config file {candidate}: {exc}") from exc
        try:
            loaded = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML in {candidate}: {exc}") from exc
        if loaded is not None and not isinstance(loaded, dict):
            raise ConfigError(f"{candidate}: top level must be a mapping")
        data = loaded or {}
    cfg = config_from_dict(data)
    override = data_dir or os.environ.get("HONEYINTEL_DATA_DIR")
    if override:
        cfg.data_dir = override
    return cfg


def dump_config(cfg: AppConfig) -> str:
    """Serialise a configuration to YAML."""
    return yaml.safe_dump(cfg.to_dict(), sort_keys=False)

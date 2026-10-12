"""Configuration, schema helpers, text utilities and structured logging."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path

import pytest

from honeyintel.config import AppConfig, ConfigError, config_from_dict, dump_config, load_config
from honeyintel.logutil import JsonFormatter, KeyValueFormatter, get_logger, setup_logging
from honeyintel.schema import EventType, format_ts, make_event, new_id, normalize_ip
from honeyintel.textutil import decode_deep, extract_urls, shorten


def test_defaults_are_valid() -> None:
    cfg = AppConfig()
    assert cfg.sensors.ssh.port == 2222
    assert cfg.dashboard.bind == "127.0.0.1"
    assert cfg.engine.enrichment.rdns_enabled is False


def test_yaml_override_and_resolve(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(
        "data_dir: /srv/hp\nsensors:\n  ssh:\n    port: 2200\n    accepted_credentials: ['root:toor']\n",
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg.sensors.ssh.port == 2200
    assert cfg.sensors.ssh.accepted_credentials == ["root:toor"]
    assert cfg.resolve("logs") == Path("/srv/hp") / "logs"
    assert cfg.resolve(str(tmp_path)) == tmp_path


def test_data_dir_override_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HONEYINTEL_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("HONEYINTEL_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    assert load_config().data_dir == str(tmp_path)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"nope": 1}, "unknown key"),
        ({"sensors": {"ssh": {"port": "abc"}}}, "expected int"),
        ({"sensors": {"ssh": {"enabled": "maybe"}}}, "boolean"),
        ({"sensors": {"ssh": {"login_success_rate": 2}}}, "login_success_rate"),
        ({"engine": {"ml": {"clustering": "kmeans"}}}, "clustering"),
        ({"sensors": {"ssh": {"accepted_credentials": ["nocolon"]}}}, "user:pass"),
        ({"sensors": "x"}, "mapping"),
        ({"sensors": {"ssh": {"accepted_credentials": "root:toor"}}}, "list"),
        ({"sensors": {"ssh": {"port": 1.5}}}, "integer"),
        ({"sensors": {"ssh": {"port": True}}}, "boolean"),
        ({"log_level": {"a": 1}}, "string"),
    ],
)
def test_invalid_config_rejected(data: dict, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        config_from_dict(data)


def test_bool_strings_and_optional(tmp_path: Path) -> None:
    cfg = config_from_dict(
        {
            "sensors": {"ssh": {"enabled": "no", "advertised_port": None}},
            "engine": {"enrichment": {"static_geo_file": "geo.json"}},
        }
    )
    assert cfg.sensors.ssh.enabled is False
    assert cfg.sensors.ssh.advertised_port is None
    assert cfg.engine.enrichment.static_geo_file == "geo.json"


def test_bad_yaml_and_missing_file(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [1, 2", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(bad)
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "missing.yaml")
    listy = tmp_path / "list.yaml"
    listy.write_text("- 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(listy)


def test_dump_roundtrip() -> None:
    import yaml

    cfg = AppConfig()
    again = config_from_dict(yaml.safe_load(dump_config(cfg)))
    assert again == cfg


def test_make_event_shape() -> None:
    ts = datetime(2026, 1, 2, 3, 4, 5, 6000, tzinfo=UTC)
    ev = make_event(
        sensor="ssh",
        event_type=EventType.AUTH_ATTEMPT,
        session_id="s",
        src_ip="192.0.2.1",
        src_port=1,
        dst_port=22,
        sensor_id="hp",
        timestamp=ts,
        username="root",
    )
    assert ev["timestamp"] == "2026-01-02T03:04:05.006000Z"
    assert ev["event_type"] == "auth.attempt"
    assert ev["payload"] == {"username": "root"}
    assert len(new_id()) == 32
    assert format_ts(datetime(2026, 1, 1)) == "2026-01-01T00:00:00.000000Z"


def test_normalize_ip() -> None:
    assert normalize_ip("::ffff:192.0.2.5") == "192.0.2.5"
    assert normalize_ip(" 2001:DB8::1 ") == "2001:db8::1"
    assert normalize_ip("fe80::1%eth0") == "fe80::1"
    with pytest.raises(ValueError):
        normalize_ip("not-an-ip")


def test_textutil() -> None:
    assert extract_urls("get http://example.com/a.sh; then ftp://example.org/b, http://example.com/a.sh") == [
        "http://example.com/a.sh",
        "ftp://example.org/b",
    ]
    assert decode_deep("%252e%252e") == ".."
    assert shorten("a  b\n c", 10) == "a b c"
    assert shorten("x" * 50, 10).endswith("…")


def test_logging_formatters(capsys: pytest.CaptureFixture[str]) -> None:
    record = logging.LogRecord("honeyintel.x", logging.INFO, __file__, 1, "hello", (), None)
    record.files = 3
    doc = json.loads(JsonFormatter().format(record))
    assert doc["msg"] == "hello" and doc["files"] == 3
    assert "files=3" in KeyValueFormatter().format(record)
    setup_logging("DEBUG", "json")
    get_logger("unit").info("structured", extra={"k": "v"})
    err = capsys.readouterr().err
    assert '"k": "v"' in err
    setup_logging("INFO", "text")
    assert get_logger("honeyintel.y").name == "honeyintel.y"


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", ["honeyintel.example.yaml", "docker.yaml"])
def test_shipped_configs_are_valid(name: str) -> None:
    cfg = load_config(ROOT / "config" / name)
    assert cfg.sensors.ssh.port == 2222


def test_example_config_documents_every_default() -> None:
    import yaml

    example = config_from_dict(
        yaml.safe_load((ROOT / "config" / "honeyintel.example.yaml").read_text(encoding="utf-8"))
    )
    assert example == AppConfig()

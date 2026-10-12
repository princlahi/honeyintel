"""Run the Streamlit app headlessly against the fixture database (no browser, no server)."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest

import honeyintel.dashboard as dashboard_pkg

APP = str(Path(dashboard_pkg.__file__).parent / "app.py")


def page_text(at: AppTest) -> str:
    return " ".join(m.value for m in at.markdown)


def test_dashboard_renders_every_tab(loaded, cfg, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("HONEYINTEL_DATA_DIR", cfg.data_dir)
    monkeypatch.delenv("HONEYINTEL_CONFIG", raising=False)
    at = AppTest.from_file(APP, default_timeout=90).run()
    assert not at.exception, [e.value for e in at.exception]
    text = page_text(at)
    assert "Attack activity overview" in text
    for label in ("Events", "Source IPs", "Login attempts", "Findings"):
        assert f'hi-kpi-label">{label}<' in text
    assert "hi-matrix" in text  # ATT&CK Navigator-style matrix rendered
    assert len(at.tabs) == 7
    assert "192.0.2.10" in text
    # anonymise switch: IPs disappear from every custom HTML fragment
    at.toggle[0].set_value(True).run()
    assert not at.exception, [e.value for e in at.exception]
    text = page_text(at)
    assert "IPs anonymised" in text
    assert "192.0.2.10" not in text


def test_dashboard_dark_theme(loaded, cfg, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    config = tmp_path / "dark.yaml"
    config.write_text(f"data_dir: {Path(cfg.data_dir).as_posix()}\ndashboard:\n  theme: dark\n", encoding="utf-8")
    monkeypatch.setenv("HONEYINTEL_CONFIG", str(config))
    monkeypatch.delenv("HONEYINTEL_DATA_DIR", raising=False)
    at = AppTest.from_file(APP, default_timeout=90).run()
    assert not at.exception, [e.value for e in at.exception]
    assert "#0B1220" in page_text(at) or "#111A2B" in page_text(at)  # dark tokens in the injected CSS


def test_dashboard_without_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HONEYINTEL_DATA_DIR", str(tmp_path / "empty"))
    monkeypatch.delenv("HONEYINTEL_CONFIG", raising=False)
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    assert "No database" in at.error[0].value

"""Run the Streamlit app headlessly against the fixture database (no browser, no server)."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest

import honeyintel.dashboard as dashboard_pkg

APP = str(Path(dashboard_pkg.__file__).parent / "app.py")


def test_dashboard_renders_every_tab(loaded, cfg, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("HONEYINTEL_DATA_DIR", cfg.data_dir)
    monkeypatch.delenv("HONEYINTEL_CONFIG", raising=False)
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception, [e.value for e in at.exception]
    assert at.title[0].value == "Honeypot Threat Intelligence"
    labels = [m.label for m in at.metric]
    assert "Source IPs" in labels and "Findings" in labels
    # anonymise toggle: re-run with masking on
    at.toggle[0].set_value(True).run()
    assert not at.exception, [e.value for e in at.exception]


def test_dashboard_without_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HONEYINTEL_DATA_DIR", str(tmp_path / "empty"))
    monkeypatch.delenv("HONEYINTEL_CONFIG", raising=False)
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    assert "No database" in at.error[0].value

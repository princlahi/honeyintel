"""Dashboard design system: tokens, contrast, generated Streamlit config, HTML escaping, charts."""

from __future__ import annotations

import tomllib
from datetime import datetime

import pandas as pd
import pytest

from honeyintel.dashboard import charts, theme
from honeyintel.dashboard import data as dd
from honeyintel.engine.indicators import mask_password
from honeyintel.reporting import stats

PALETTES = [theme.LIGHT, theme.DARK]


def luminance(hex_color: str) -> float:
    def channel(c: int) -> float:
        v = c / 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4

    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("p", PALETTES, ids=lambda p: p.mode)
def test_text_contrast_meets_wcag_aa(p: theme.Palette) -> None:
    assert contrast(p.text, p.background) >= 7
    assert contrast(p.text, p.surface) >= 7
    assert contrast(p.muted, p.surface) >= 4.5
    assert contrast(p.muted, p.background) >= 4.5
    for name, (fg, bg) in p.severity.items():
        assert contrast(fg, bg) >= 4.5, name


def test_palette_selection() -> None:
    assert theme.palette("dark") is theme.DARK
    assert theme.palette("light") is theme.LIGHT
    assert theme.palette("anything-else") is theme.LIGHT


@pytest.mark.parametrize("p", PALETTES, ids=lambda p: p.mode)
def test_streamlit_config_is_valid(p: theme.Palette) -> None:
    from streamlit import config as st_config

    st_config.get_option("theme.base")  # make sure the option registry is populated
    doc = tomllib.loads(theme.streamlit_config_toml(p))
    assert doc["theme"]["base"] == p.mode
    assert doc["theme"]["primaryColor"] == p.primary
    assert doc["client"]["toolbarMode"] == "minimal"
    assert doc["browser"]["gatherUsageStats"] is False
    known = set(st_config._config_options)
    for section, values in doc.items():
        for key, value in values.items():
            if isinstance(value, dict):  # [theme.sidebar]
                for sub in value:
                    assert f"{section}.{key}.{sub}" in known, f"{section}.{key}.{sub}"
            else:
                assert f"{section}.{key}" in known, f"{section}.{key}"


def test_css_covers_every_severity() -> None:
    css = theme.css(theme.LIGHT)
    for name in theme.SEVERITIES:
        assert f".hi-sev-{name}" in css
        assert f".hi-row-{name}" in css
    assert "prefers-reduced-motion" in css and ":focus-visible" in css


def test_html_fragments_escape_attacker_text() -> None:
    hostile = '<b>bold</b> & "quoted"'
    fragments = [
        theme.finding_card("high", hostile, hostile, hostile),
        theme.ip_card(hostile, hostile, [(hostile, hostile)]),
        theme.kpi_cards([(hostile, hostile, hostile)]),
        theme.section(hostile, hostile),
        theme.header_html(hostile, hostile, False),
        theme.brand_html(theme.LIGHT, hostile),
    ]
    for fragment in fragments:
        assert "<b>bold</b>" not in fragment
        assert "&lt;b&gt;bold&lt;/b&gt; &amp; &quot;quoted&quot;" in fragment
    assert theme.severity_pill("bogus") == '<span class="hi-sev hi-sev-info">info</span>'
    assert "hi-chip-on" in theme.header_html("w", "s", True)
    assert theme.severity_style(theme.LIGHT)("critical").startswith("color:#FFFFFF;background-color:#7F1D1D")


def test_attack_matrix(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    coverage = stats.technique_coverage(stats.findings(engine))
    out = theme.attack_matrix_html(coverage, theme.LIGHT)
    tactics = [t for t in ("Reconnaissance", "Resource Development", "Credential Access", "Discovery") if t in out]
    assert tactics == sorted(tactics, key=out.index)  # kill-chain order
    assert "T1110.001" in out and "IPs &middot;" in out
    assert "Not observed:" in out and "Exfiltration" in out
    assert theme.attack_matrix_html(pd.DataFrame(), theme.LIGHT) == ""
    assert theme.attack_matrix_html(coverage, theme.DARK).count("hi-tactic-name") == coverage["tactic"].nunique()


def test_data_display_helpers(loaded, dataset) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    f = stats.findings(engine)
    table = dd.findings_table(f, lambda ip: "masked")
    assert table.columns.tolist()[:3] == ["Severity", "Finding", "Technique"]
    assert table["Attacker IPs"].str.startswith("masked").all()
    assert table["Detector"].isin({"Rule", "ML"}).all()
    many = f.assign(ips=[["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"]] * len(f))
    assert dd.findings_table(many)["Attacker IPs"].iloc[0].endswith("+2")
    assert dd.findings_table(pd.DataFrame()).empty
    cov = dd.coverage_table(stats.technique_coverage(f))
    assert cov.columns.tolist() == ["Tactic", "Technique", "Findings", "Attacker IPs", "Max severity"]
    assert dd.coverage_table(pd.DataFrame()).empty
    cards = {label: (value, sub) for label, value, sub in dd.kpis(stats.summary(engine), f, stats.geo(engine))}
    assert cards["Source IPs"][0] == str(len(dataset[1]))
    assert "reached the fake shell" in cards["Login attempts"][1]
    assert cards["Findings"][1].startswith("1 critical")
    assert cards["Countries"][1] == "top: Private/Reserved"
    events = stats.ip_events(engine, "203.0.113.20")
    masked = dd.replay(events, mask_secret=mask_password)
    assert masked["detail"].str.contains("'a******3'", regex=False).any()
    assert not masked["detail"].str.contains("admin123", regex=False).any()


def test_window_label() -> None:
    assert dd.window_label(datetime(2026, 10, 1, 8), datetime(2026, 10, 1, 19, 5)) == "1 Oct 2026 08:00 – 19:05 UTC"
    assert dd.window_label("2026-10-01 08:00:00", "2026-10-07 10:00:00") == "1 Oct – 7 Oct 2026 UTC"
    assert dd.window_label(datetime(2025, 12, 30), datetime(2026, 1, 2)) == "30 Dec 2025 – 2 Jan 2026 UTC"
    assert dd.window_label(None, None) == "no data"


def test_charts_use_theme(loaded) -> None:  # type: ignore[no-untyped-def]
    engine, _ = loaded
    p = theme.LIGHT
    geo = stats.geo(engine).assign(latitude=10.0, longitude=20.0)
    fig = charts.geo_map(geo, p, lambda ip: "x")
    assert fig.layout.geo.landcolor == p.land and fig.layout.paper_bgcolor == "rgba(0,0,0,0)"
    assert max(fig.data[0].marker.size) == pytest.approx(28)
    bars = charts.severity_bars({"critical": 1, "medium": 3}, p)
    assert list(bars.data[0].y) == ["Info", "Low", "Medium", "High", "Critical"]
    assert bars.data[0].marker.color[-1] == p.severity["critical"][1]
    tl = stats.timeline(engine, freq="h")
    act = charts.activity(tl, p)
    assert [t.name for t in act.data] == ["SSH", "HTTP", "TELNET"]
    assert act.data[0].line.color == p.sensors["ssh"]
    top = charts.top_bars(["same-long-prefix-" * 3 + "a", "same-long-prefix-" * 3 + "b"], [5, 3], p)
    assert list(top.data[0].y) == [0, 1] and len(set(top.layout.yaxis.ticktext)) == 1  # clipped labels collide...
    assert len(top.data[0].x) == 2  # ...but bars stay separate
    camp = stats.campaigns(engine)
    scatter = charts.campaign_scatter(dd.cluster_points(camp["ips"], camp["clusters"]), p, str)
    names = [t.name for t in scatter.data]
    assert names[-1] == "Anomaly (Isolation Forest)" and "unclustered" in names
    unclustered = next(t for t in scatter.data if t.name == "unclustered")
    assert unclustered.marker.color == p.neutral
    assert charts._alpha("#1E40AF", 0.5) == "rgba(30,64,175,0.5)"


def test_inline_code_rendering_is_escape_first() -> None:
    assert (
        theme.rich("ran `uname -a` then `ls`")
        == 'ran <code class="hi-code">uname -a</code> then <code class="hi-code">ls</code>'
    )
    hostile = theme.rich("`<b>x</b>` & <i>y</i>")
    assert "<b>" not in hostile and "<i>" not in hostile
    assert hostile == '<code class="hi-code">&lt;b&gt;x&lt;/b&gt;</code> &amp; &lt;i&gt;y&lt;/i&gt;'
    assert "hi-code" in theme.finding_card("low", "t", "m", "ran `whoami`")
    assert (theme.plural(1, "IP"), theme.plural(3, "IP"), theme.plural(0, "finding")) == ("1 IP", "3 IPs", "0 findings")


def test_report_code_spans_filter() -> None:
    from honeyintel.reporting.report import code_spans

    assert str(code_spans("ran `whoami`")) == "ran <code>whoami</code>"
    assert str(code_spans("`<b>`")) == "<code>&lt;b&gt;</code>"

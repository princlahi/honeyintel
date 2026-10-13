"""Streamlit analyst dashboard.

Launch with ``honeyintel dashboard`` (binds to 127.0.0.1; the theme comes from
``dashboard.theme``). The database is opened read-only. The sidebar switch masks
IPs and passwords for screenshots meant for sharing.

Layout, colours and HTML fragments live in ``theme.py``, figures in
``charts.py`` and data shaping in ``data.py`` - all three are unit tested; this
module only arranges them.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from honeyintel import __version__
from honeyintel.config import load_config
from honeyintel.dashboard import charts, theme
from honeyintel.dashboard import data as dd
from honeyintel.engine.db import make_engine
from honeyintel.engine.indicators import Indicator, mask_password, prepare_for_export, to_csv, to_stix_bundle
from honeyintel.reporting import stats
from honeyintel.reporting.anonymize import anonymize_text, make_anonymizer

st.set_page_config(
    page_title="honeyintel - threat intelligence",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def _engine(config_path: str | None, data_dir: str | None):  # type: ignore[no-untyped-def]
    # Keyed on the config inputs so a changed config/data dir never reuses a stale engine.
    cfg = load_config(config_path, data_dir)
    return cfg, make_engine(cfg.db_path, readonly=True)


cfg, engine = _engine(os.environ.get("HONEYINTEL_CONFIG"), os.environ.get("HONEYINTEL_DATA_DIR"))
P = theme.palette(cfg.dashboard.theme)
st.markdown(theme.css(P), unsafe_allow_html=True)


def html(fragment: str) -> None:
    """Render a trusted HTML fragment built by theme.py (which escapes all data)."""
    st.markdown(fragment, unsafe_allow_html=True)


def show(fig: go.Figure, tools: bool = False) -> None:
    """Plot with our own template (theme=None) and a quiet toolbar."""
    st.plotly_chart(
        fig,
        width="stretch",
        theme=None,
        config={"displayModeBar": "hover" if tools else False, "displaylogo": False},
    )


if not cfg.db_path.exists():
    st.error(f"No database at {cfg.db_path}. Run `honeyintel ingest` and `honeyintel detect` first.")
    st.stop()


@st.cache_data(ttl=60)
def bounds() -> tuple[datetime | None, datetime | None]:
    return stats.data_bounds(engine)


@st.cache_data(ttl=60)
def load(start: datetime, end: datetime) -> dict[str, Any]:
    g = stats.geo(engine, start, end)
    return {
        "summary": stats.summary(engine, start, end),
        "timeline": stats.timeline(engine, start, end, "h" if (end - start) <= timedelta(days=4) else "D"),
        "geo": g,
        "countries": stats.country_counts(g),
        "asns": stats.asn_counts(g),
        "findings": stats.findings(engine, start, end),
        "users": stats.top_values(engine, "username", "auth.attempt", start, end, 12),
        "passwords": stats.top_values(engine, "password", "auth.attempt", start, end, 12),
        "pairs": stats.top_credentials(engine, start, end, 25),
        "ports": stats.top_ports(engine, start, end),
        "paths": stats.top_values(engine, "http_path", "http.request", start, end, 20),
        "commands": stats.top_values(engine, "command", "shell.command", start, end, 20),
        "agents": stats.top_values(engine, "user_agent", "http.request", start, end, 15),
    }


lo, hi = bounds()
if lo is None or hi is None:
    st.info("The database is empty. Ingest some honeypot logs first.")
    st.stop()

# ----------------------------------------------------------------------------- sidebar
with st.sidebar:
    html(theme.brand_html(P, __version__))
    html('<div class="hi-side-label">Filters</div>')
    rng = st.date_input(
        "Observation window (UTC)", value=(lo.date(), hi.date()), min_value=lo.date(), max_value=hi.date()
    )
    anon_on = st.toggle(
        "Anonymise for screenshots",
        value=cfg.reporting.anonymize,
        help="Masks IP addresses and passwords everywhere on the page.",
    )
    if st.button("Refresh data", icon=":material/refresh:", width="stretch"):
        st.cache_data.clear()
    html(
        f'<div class="hi-side-note">Database (read-only)<br><span class="hi-mono">{theme.esc(cfg.db_path)}</span>'
        f"<br><br>Bound to {theme.esc(cfg.dashboard.bind)}. Reach it through an SSH tunnel; never expose it publicly.</div>"
    )

start_d, end_d = rng if isinstance(rng, tuple) and len(rng) == 2 else (lo.date(), hi.date())
start = datetime.combine(start_d, datetime.min.time())
end = datetime.combine(end_d, datetime.max.time())
anon = make_anonymizer(cfg.reporting.anonymize_mode, cfg.reporting.anonymize_salt) if anon_on else (lambda ip: ip)


def text(value: object) -> str:
    """Free text with IPs anonymised when the switch is on."""
    return anonymize_text(str(value), anon) if anon_on else str(value)


def secret(value: object) -> str:
    """Passwords are masked when the switch is on."""
    return mask_password(str(value)) if anon_on else str(value)


d = load(start, end)
s = d["summary"]
findings: pd.DataFrame = d["findings"]
geo: pd.DataFrame = d["geo"]
sev_style = theme.severity_style(P)

sensors = ", ".join(name.upper() for name in s["sensors"]) or "none"
html(theme.header_html(dd.window_label(s["first"], s["last"]), sensors, anon_on))
html(theme.kpi_cards(dd.kpis(s, findings, geo)))

tabs = st.tabs(
    [
        "Overview",
        "Credentials & targets",
        "ATT&CK",
        "Campaigns",
        f"Findings ({len(findings)})",
        "Attacker",
        "Indicators",
    ]
)

# ----------------------------------------------------------------------------- overview
with tabs[0]:
    left, right = st.columns([5, 3], gap="large")
    with left:
        located = int(geo[["latitude", "longitude"]].notna().all(axis=1).sum()) if not geo.empty else 0
        html(theme.section("Attack sources", f"{located} of {len(geo)} IPs located · bubble area = events"))
        if located == 0:
            st.info("No coordinates yet. Add MaxMind GeoLite2 or DB-IP Lite databases to enable the map.")
        else:
            show(charts.geo_map(geo, P, anon), tools=True)
            for line in stats.geo_credits(engine):
                st.caption(line)
    with right:
        html(theme.section("Findings by severity", f"{len(findings)} total"))
        show(charts.severity_bars(dd.severity_counts(findings), P))
    left, right = st.columns([5, 3], gap="large")
    with left:
        tl: pd.DataFrame = d["timeline"]
        html(
            theme.section(
                "Activity over time",
                "events per hour by sensor" if (end - start) <= timedelta(days=4) else "events per day by sensor",
            )
        )
        if tl.empty:
            st.caption("No events in this window.")
        else:
            show(charts.activity(tl, P))
    with right:
        coverage = stats.technique_coverage(findings)
        html(theme.section("Most widespread techniques", "distinct attacker IPs"))
        if coverage.empty:
            st.caption("No findings in this window.")
        else:
            top = coverage.sort_values(["ips", "findings"], ascending=False).head(6)
            st.dataframe(
                pd.DataFrame({"Technique": top["technique_id"] + " " + top["technique_name"], "IPs": top["ips"]}),
                hide_index=True,
                width="stretch",
            )
    c1, c2 = st.columns(2, gap="large")
    with c1:
        html(theme.section("Top countries"))
        st.dataframe(dd.country_table(d["countries"]), hide_index=True, width="stretch")
    with c2:
        html(theme.section("Top networks (ASN)", "hosting / cloud ranges flagged"))
        st.dataframe(dd.asn_table(d["asns"]), hide_index=True, width="stretch")

# ----------------------------------------------------------------------------- credentials & targets
with tabs[1]:
    users: pd.DataFrame = d["users"]
    passwords: pd.DataFrame = d["passwords"]
    c1, c2 = st.columns(2, gap="large")
    with c1:
        html(theme.section("Most tried usernames", f"top {len(users)}"))
        if not users.empty:
            show(charts.top_bars(users["value"].astype(str).tolist(), users["count"].astype(float).tolist(), P))
    with c2:
        html(theme.section("Most tried passwords", "masked" if anon_on else f"top {len(passwords)}"))
        if not passwords.empty:
            show(
                charts.top_bars(
                    [secret(v) for v in passwords["value"]],
                    passwords["count"].astype(float).tolist(),
                    P,
                    color=P.accent,
                )
            )
    pairs: pd.DataFrame = d["pairs"]
    html(theme.section("Username / password pairs", "most attempted"))
    st.dataframe(
        pd.DataFrame(
            {
                "Username": pairs["username"],
                "Password": pairs["password"].map(secret),
                "Attempts": pairs["count"],
                "Source IPs": pairs["ips"],
            }
        ),
        hide_index=True,
        width="stretch",
    )
    c1, c2 = st.columns(2, gap="large")
    with c1:
        html(theme.section("Targeted ports"))
        ports: pd.DataFrame = d["ports"]
        st.dataframe(
            ports.rename(
                columns={"port": "Port", "sensor": "Service", "connections": "Connections", "ips": "Source IPs"}
            ),
            hide_index=True,
            width="stretch",
        )
    with c2:
        html(theme.section("HTTP paths"))
        paths: pd.DataFrame = d["paths"]
        st.dataframe(
            pd.DataFrame({"Path": paths["value"].map(text), "Requests": paths["count"], "Source IPs": paths["ips"]}),
            hide_index=True,
            width="stretch",
        )
    commands: pd.DataFrame = d["commands"]
    html(theme.section("Shell commands", "typed into the fake shell - never executed"))
    st.dataframe(
        pd.DataFrame(
            {"Command": commands["value"].map(text), "Times": commands["count"], "Source IPs": commands["ips"]}
        ),
        hide_index=True,
        width="stretch",
    )
    agents: pd.DataFrame = d["agents"]
    html(theme.section("HTTP user agents"))
    st.dataframe(
        pd.DataFrame({"User agent": agents["value"], "Requests": agents["count"], "Source IPs": agents["ips"]}),
        hide_index=True,
        width="stretch",
    )

# ----------------------------------------------------------------------------- ATT&CK
with tabs[2]:
    coverage = stats.technique_coverage(findings)
    if coverage.empty:
        st.info("No findings in this window.")
    else:
        html(
            theme.section(
                "MITRE ATT&CK coverage",
                f"{len(coverage)} techniques across {coverage['tactic'].nunique()} tactics · colour = distinct attacker IPs",
            )
        )
        html(theme.attack_matrix_html(coverage, P))
        html(theme.section("Technique detail"))
        st.dataframe(
            dd.coverage_table(coverage).style.map(sev_style, subset=["Max severity"]),
            hide_index=True,
            width="stretch",
        )

# ----------------------------------------------------------------------------- campaigns
with tabs[3]:
    camp = stats.campaigns(engine)
    clusters, ip_scores = camp["clusters"], camp["ips"]
    if ip_scores.empty:
        st.info("Not enough attackers yet to build behavioural campaigns (run `honeyintel detect` with more data).")
    else:
        left, right = st.columns([3, 2], gap="large")
        with left:
            html(theme.section("Behavioural map", "similar behaviour plots close together · ringed = anomaly"))
            show(charts.campaign_scatter(dd.cluster_points(ip_scores, clusters), P, anon), tools=True)
        with right:
            html(theme.section("Campaigns", f"{len(clusters)} found"))
            for _, c in clusters.iterrows():
                with st.expander(f"#{c['cluster_id']}  {c['label']}  ·  {c['n_members']} IPs"):
                    st.write(text(c["description"]))
                    st.code("\n".join(anon(ip) for ip in c["members"][:200]), language=None)
        html(theme.section("Most anomalous attackers", "Isolation Forest, 0-1 score"))
        st.dataframe(
            dd.anomaly_table(ip_scores, clusters, anon),
            hide_index=True,
            width="stretch",
            column_config={
                "Anomaly score": st.column_config.ProgressColumn(
                    "Anomaly score", min_value=0, max_value=1, format="%.2f"
                )
            },
        )

# ----------------------------------------------------------------------------- findings
with tabs[4]:
    if findings.empty:
        st.info("No findings in this window.")
    else:
        with st.container(border=True):
            f1, f2, f3, f4, f5 = st.columns([1.2, 1.4, 1.2, 1.1, 1.1])
            sevs = f1.multiselect("Severity", dd.SEVERITY_ORDER, placeholder="All")
            cats = f2.multiselect("Category", sorted(findings["category"].unique()), placeholder="All")
            techs = f3.multiselect("Technique", sorted(findings["technique_id"].unique()), placeholder="All")
            ip_q = f4.text_input("IP contains", placeholder="e.g. 203.0.113")
            min_conf = f5.slider("Min. confidence", 0.0, 1.0, 0.0, 0.05)
        view = dd.filter_findings(findings, sevs, cats, techs, ip_q, min_conf)
        html(theme.section("Findings", f"{len(view)} of {len(findings)} shown · highest severity first"))
        table = dd.findings_table(view, anon if anon_on else None)
        st.dataframe(
            table.style.map(sev_style, subset=["Severity"]),
            hide_index=True,
            width="stretch",
            height=min(560, 38 + 35 * max(1, len(table))),
            column_config={
                "Confidence": st.column_config.ProgressColumn("Confidence", min_value=0, max_value=1, format="percent"),
                "First seen": st.column_config.DatetimeColumn("First seen", format="D MMM YYYY, HH:mm"),
                "Last seen": st.column_config.DatetimeColumn("Last seen", format="D MMM YYYY, HH:mm"),
            },
        )
        html(theme.section("Explanations", "top 30 shown"))
        for _, row in view.head(30).iterrows():
            with st.expander(f"{row['severity'].upper()}  ·  {row['title']}  ·  {anon(row['primary_ip'])}"):
                meta = (
                    f"{row['technique_id']} {row['technique_name']} · {row['tactic']} · "
                    f"confidence {row['confidence']:.0%} · {row['evidence_count']} evidence events · {row['detector']}"
                )
                html(theme.finding_card(row["severity"], row["title"], meta, text(row["explanation"])))
                st.json(json.loads(text(json.dumps(row["details"], default=str))), expanded=False)

# ----------------------------------------------------------------------------- attacker drill-down
with tabs[5]:
    ranked = geo["ip"].tolist()
    if not ranked:
        st.info("No attackers in this window.")
    else:
        labels = {anon(ip): ip for ip in ranked}
        choice = st.selectbox("Attacker (most active first)", list(labels))
        ip = labels[choice]
        prof = stats.ip_profile(engine, ip)
        info, score = prof["info"], prof["score"]
        camp = stats.campaigns(engine)
        campaign = "-"
        if score:
            campaign = dd.campaign_name(int(score["cluster_id"]), dd._campaign_labels(camp["clusters"]))
        events = stats.ip_events(engine, ip)
        location = (
            " · ".join(str(x) for x in (info.get("country"), info.get("city"), info.get("rdns")) if x)
            or "No location data"
        )
        facts = [
            ("Network", f"AS{int(info['asn'])} {info.get('as_org') or ''}" if info.get("asn") else "-"),
            ("Hosting / cloud", "yes" if info.get("is_hosting") else "no"),
            ("Anomaly score", f"{score['anomaly_score']:.2f}" if score else "-"),
            ("Campaign", campaign),
            ("Events", f"{len(events):,}"),
            ("Active", dd.window_label(events["ts"].min(), events["ts"].max()) if not events.empty else "-"),
        ]
        html(theme.ip_card(anon(ip), location, facts))
        ip_findings = findings[findings["ips"].map(lambda ips: ip in ips)] if not findings.empty else findings
        html(theme.section("Findings", f"{len(ip_findings)}"))
        if ip_findings.empty:
            st.caption("No findings for this IP in the window.")
        for _, row in ip_findings.iterrows():
            meta = (
                f"{row['technique_id']} {row['technique_name']} · {row['tactic']} · confidence {row['confidence']:.0%}"
            )
            html(theme.finding_card(row["severity"], row["title"], meta, text(row["explanation"])))
        html(theme.section("Session replay", f"{len(events)} events in order"))
        replay = dd.replay(events, anon if anon_on else None, mask_secret=mask_password if anon_on else None)
        st.dataframe(
            replay.rename(
                columns={
                    "time": "Time (UTC)",
                    "session": "Session",
                    "connection": "Connection",
                    "sensor": "Sensor",
                    "event": "Event",
                    "detail": "Detail",
                }
            ),
            hide_index=True,
            width="stretch",
            height=min(620, 38 + 35 * max(1, len(replay))),
        )

# ----------------------------------------------------------------------------- indicators
with tabs[6]:
    ind = stats.indicators(engine)
    if ind.empty:
        st.info("No indicators yet - run `honeyintel detect`.")
    else:
        items = [Indicator.from_row(r) for r in ind.to_dict(orient="records")]
        shown = prepare_for_export(items, include_credentials=True, anon_ip=anon if anon_on else None)
        counts = pd.Series([i.kind for i in shown]).value_counts()
        kinds = ["all", *sorted(counts.index)]
        kind = (
            st.segmented_control(
                "Type",
                kinds,
                default="all",
                format_func=lambda k: f"{k} · {len(shown) if k == 'all' else int(counts[k]):,}",
            )
            or "all"
        )
        view = [i for i in shown if kind == "all" or i.kind == kind]
        st.dataframe(
            pd.DataFrame(
                {
                    "Type": [i.kind for i in view],
                    "Value": [text(i.value) for i in view],
                    "Seen": [i.count for i in view],
                    "Sources": [i.n_sources for i in view],
                    "First seen": [i.first_seen for i in view],
                    "Last seen": [i.last_seen for i in view],
                }
            ).sort_values("Seen", ascending=False),
            hide_index=True,
            width="stretch",
            height=480,
            column_config={
                "First seen": st.column_config.DatetimeColumn("First seen", format="D MMM YYYY, HH:mm"),
                "Last seen": st.column_config.DatetimeColumn("Last seen", format="D MMM YYYY, HH:mm"),
            },
        )
        export = prepare_for_export(items, include_credentials=False, anon_ip=anon if anon_on else None)
        html(theme.section("Export", "credentials are excluded from downloads"))
        c1, c2, _ = st.columns([1, 1, 2])
        c1.download_button(
            "Download CSV", to_csv(export), "indicators.csv", "text/csv", icon=":material/download:", width="stretch"
        )
        c2.download_button(
            "Download STIX 2.1",
            json.dumps(to_stix_bundle(export, cfg.reporting.organization), indent=2),
            "indicators.stix.json",
            "application/json",
            icon=":material/download:",
            width="stretch",
        )

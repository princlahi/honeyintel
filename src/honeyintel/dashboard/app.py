"""Streamlit analyst dashboard.

Launch with ``honeyintel dashboard`` (binds to 127.0.0.1). The database is
opened read-only. Use the sidebar toggle to anonymise IPs before taking
screenshots for public sharing.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from honeyintel.config import load_config
from honeyintel.dashboard import data as dd
from honeyintel.engine.db import make_engine
from honeyintel.engine.indicators import Indicator, prepare_for_export, to_csv, to_stix_bundle
from honeyintel.reporting import stats
from honeyintel.reporting.anonymize import anonymize_text, make_anonymizer

st.set_page_config(page_title="honeyintel", page_icon="🍯", layout="wide")


@st.cache_resource
def _engine(config_path: str | None, data_dir: str | None):  # type: ignore[no-untyped-def]
    # Keyed on the config inputs so a changed config/data dir never reuses a stale engine.
    cfg = load_config(config_path, data_dir)
    return cfg, make_engine(cfg.db_path, readonly=True)


cfg, engine = _engine(os.environ.get("HONEYINTEL_CONFIG"), os.environ.get("HONEYINTEL_DATA_DIR"))
if not cfg.db_path.exists():
    st.error(f"No database at {cfg.db_path}. Run `honeyintel ingest` and `honeyintel detect` first.")
    st.stop()


@st.cache_data(ttl=60)
def bounds() -> tuple[datetime | None, datetime | None]:
    return stats.data_bounds(engine)


@st.cache_data(ttl=60)
def load(start: datetime, end: datetime) -> dict[str, object]:
    g = stats.geo(engine, start, end)
    return {
        "summary": stats.summary(engine, start, end),
        "timeline": stats.timeline(engine, start, end, "h" if (end - start) <= timedelta(days=4) else "D"),
        "geo": g,
        "countries": stats.country_counts(g),
        "asns": stats.asn_counts(g),
        "findings": stats.findings(engine, start, end),
        "users": stats.top_values(engine, "username", "auth.attempt", start, end, 15),
        "passwords": stats.top_values(engine, "password", "auth.attempt", start, end, 15),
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
st.sidebar.title("🍯 honeyintel")
rng = st.sidebar.date_input("Period (UTC)", value=(lo.date(), hi.date()), min_value=lo.date(), max_value=hi.date())
start_d, end_d = rng if isinstance(rng, tuple) and len(rng) == 2 else (lo.date(), hi.date())
start = datetime.combine(start_d, datetime.min.time())
end = datetime.combine(end_d, datetime.max.time())
anon_on = st.sidebar.toggle("Anonymise IPs (for screenshots)", value=cfg.reporting.anonymize)
anon = make_anonymizer(cfg.reporting.anonymize_mode, cfg.reporting.anonymize_salt) if anon_on else (lambda ip: ip)
if st.sidebar.button("Refresh data"):
    st.cache_data.clear()
st.sidebar.caption(f"Database: {cfg.db_path}")
st.sidebar.caption("Bound to localhost - reach it through an SSH tunnel.")

d = load(start, end)
s = d["summary"]
findings: pd.DataFrame = d["findings"]  # type: ignore[assignment]

st.title("Honeypot Threat Intelligence")
cols = st.columns(6)
for col, (label, value) in zip(
    cols,
    [
        ("Events", s["events"]),
        ("Source IPs", s["ips"]),
        ("Countries", s["countries"]),
        ("Login attempts", s["auth"]),
        ("Shell commands", s["commands"]),
        ("Findings", len(findings)),
    ],
    strict=True,
):
    col.metric(label, f"{value:,}")

tabs = st.tabs(
    ["Overview", "Credentials & targets", "ATT&CK", "Campaigns", "Findings", "Attacker drill-down", "Indicators"]
)

# ----------------------------------------------------------------------------- overview
with tabs[0]:
    left, right = st.columns([3, 2])
    geo: pd.DataFrame = d["geo"]  # type: ignore[assignment]
    with left:
        st.subheader("Attack sources")
        pts = geo.dropna(subset=["latitude", "longitude"])
        if pts.empty:
            st.info("No coordinates available. Add MaxMind GeoLite2 databases to enable the map.")
        else:
            pts = pts.assign(label=pts["ip"].map(anon))
            fig = px.scatter_geo(
                pts,
                lat="latitude",
                lon="longitude",
                size="events",
                hover_name="label",
                hover_data={"country": True, "as_org": True, "events": True, "latitude": False, "longitude": False},
                projection="natural earth",
                size_max=30,
            )
            fig.update_layout(margin={"l": 0, "r": 0, "t": 0, "b": 0}, height=420)
            st.plotly_chart(fig, width="stretch")
    with right:
        st.subheader("Findings by severity")
        sev = dd.severity_counts(findings)
        st.plotly_chart(px.bar(x=list(sev), y=list(sev.values()), labels={"x": "", "y": "findings"}), width="stretch")
    st.subheader("Attacks over time")
    tl: pd.DataFrame = d["timeline"]  # type: ignore[assignment]
    if not tl.empty:
        st.plotly_chart(px.area(tl, x="bucket", y="count", color="sensor"), width="stretch")
    c1, c2 = st.columns(2)
    c1.subheader("Top countries")
    c1.dataframe(dd.country_table(d["countries"]), hide_index=True, width="stretch")  # type: ignore[arg-type]
    c2.subheader("Top networks (ASN)")
    c2.dataframe(dd.asn_table(d["asns"]), hide_index=True, width="stretch")  # type: ignore[arg-type]

# ----------------------------------------------------------------------------- credentials & targets
with tabs[1]:
    c1, c2 = st.columns(2)
    for col, key, title in ((c1, "users", "Top usernames"), (c2, "passwords", "Top passwords")):
        df: pd.DataFrame = d[key]  # type: ignore[assignment]
        col.subheader(title)
        if not df.empty:
            col.plotly_chart(
                px.bar(df, x="count", y="value", orientation="h").update_yaxes(autorange="reversed"), width="stretch"
            )
    st.subheader("Top username:password pairs")
    st.dataframe(d["pairs"], hide_index=True, width="stretch")
    c1, c2 = st.columns(2)
    c1.subheader("Targeted ports")
    c1.dataframe(d["ports"], hide_index=True, width="stretch")
    c2.subheader("Top HTTP paths")
    c2.dataframe(d["paths"], hide_index=True, width="stretch")
    st.subheader("Top shell commands")
    cmds: pd.DataFrame = d["commands"]  # type: ignore[assignment]
    st.dataframe(
        cmds.assign(value=cmds["value"].map(lambda c: anonymize_text(str(c), anon))) if anon_on else cmds,
        hide_index=True,
        width="stretch",
    )
    st.subheader("Top HTTP user agents")
    st.dataframe(d["agents"], hide_index=True, width="stretch")

# ----------------------------------------------------------------------------- ATT&CK
with tabs[2]:
    st.subheader("ATT&CK technique heatmap (distinct IPs)")
    matrix = dd.heatmap_matrix(findings)
    if matrix.empty:
        st.info("No findings in this period.")
    else:
        fig = px.imshow(matrix, text_auto=True, aspect="auto", color_continuous_scale="Reds")
        fig.update_layout(height=max(320, 40 * len(matrix)), margin={"l": 0, "r": 0, "t": 10, "b": 0})
        st.plotly_chart(fig, width="stretch")
        st.dataframe(stats.technique_coverage(findings), hide_index=True, width="stretch")

# ----------------------------------------------------------------------------- campaigns
with tabs[3]:
    camp = stats.campaigns(engine)
    clusters, ip_scores = camp["clusters"], camp["ips"]
    if ip_scores.empty:
        st.info("Run `honeyintel detect` with enough data to build campaign clusters.")
    else:
        pts = dd.cluster_points(ip_scores, clusters).assign(label=lambda x: x["ip"].map(anon))
        fig = px.scatter(
            pts,
            x="x",
            y="y",
            color="campaign",
            hover_name="label",
            hover_data={"anomaly_score": ":.2f", "status": True, "x": False, "y": False},
            labels={"campaign": "Campaign", "status": "Status", "anomaly_score": "Anomaly score"},
        )
        fig.update_traces(marker={"size": 10})
        flagged = pts[pts["status"] == "anomaly"]
        if not flagged.empty:
            # one legend entry for anomalies, drawn as a ring around the campaign-coloured point
            fig.add_trace(
                go.Scatter(
                    x=flagged["x"],
                    y=flagged["y"],
                    mode="markers",
                    name="Anomaly (Isolation Forest)",
                    marker={"symbol": "circle-open", "size": 22, "line": {"width": 2.5}, "color": "#ef4444"},
                    hovertext=flagged["label"],
                    hoverinfo="text",
                )
            )
        fig.update_layout(height=520, xaxis_title="PCA 1", yaxis_title="PCA 2", legend_title_text="Campaign")
        st.plotly_chart(fig, width="stretch")
        for _, c in clusters.iterrows():
            with st.expander(f"Campaign #{c['cluster_id']}: {c['label']} ({c['n_members']} IPs)"):
                st.write(c["description"])
                st.json(c["profile"], expanded=False)
                st.code("\n".join(anon(ip) for ip in c["members"][:200]))
        st.subheader("Most anomalous attackers (Isolation Forest)")
        st.dataframe(dd.anomaly_table(ip_scores, clusters, anon), hide_index=True, width="stretch")

# ----------------------------------------------------------------------------- findings
with tabs[4]:
    if findings.empty:
        st.info("No findings in this period.")
    else:
        f1, f2, f3 = st.columns(3)
        sevs = f1.multiselect("Severity", dd.SEVERITY_ORDER, default=[])
        cats = f2.multiselect("Category", sorted(findings["category"].unique()), default=[])
        techs = f3.multiselect("Technique", sorted(findings["technique_id"].unique()), default=[])
        f4, f5 = st.columns(2)
        ip_q = f4.text_input("IP contains")
        min_conf = f5.slider("Minimum confidence", 0.0, 1.0, 0.0, 0.05)
        view = dd.filter_findings(findings, sevs, cats, techs, ip_q, min_conf)
        st.caption(f"{len(view)} of {len(findings)} findings")
        table = view.assign(
            ips=view["ips"].map(lambda ips: ", ".join(anon(i) for i in ips[:3]) + (" …" if len(ips) > 3 else "")),
            explanation=view["explanation"].map(lambda t: anonymize_text(t, anon) if anon_on else t),
        )[
            [
                "severity",
                "confidence",
                "title",
                "technique_id",
                "tactic",
                "ips",
                "first_seen",
                "last_seen",
                "detector",
                "explanation",
            ]
        ]
        st.dataframe(table, hide_index=True, width="stretch", height=460)
        for _, row in view.head(30).iterrows():
            with st.expander(f"[{row['severity'].upper()}] {row['title']} - {anon(row['primary_ip'])}"):
                st.write(anonymize_text(row["explanation"], anon) if anon_on else row["explanation"])
                st.write(
                    f"**ATT&CK:** {row['technique_id']} {row['technique_name']} ({row['tactic']}) · "
                    f"**confidence** {row['confidence']:.0%} · **evidence events** {row['evidence_count']}"
                )
                st.json(row["details"], expanded=False)

# ----------------------------------------------------------------------------- drill-down
with tabs[5]:
    ips_sorted = d["geo"]["ip"].tolist()  # type: ignore[index]
    if not ips_sorted:
        st.info("No attackers in this period.")
    else:
        labels = {anon(ip): ip for ip in ips_sorted}
        choice = st.selectbox("Attacker IP (sorted by activity)", list(labels))
        ip = labels[choice]
        prof = stats.ip_profile(engine, ip)
        info, score = prof["info"], prof["score"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Country", info.get("country") or "-")
        c2.metric("Network", (info.get("as_org") or "-")[:28])
        c3.metric("Anomaly score", f"{score.get('anomaly_score', 0):.2f}" if score else "-")
        c4.metric("Hosting", "yes" if info.get("is_hosting") else "no")
        if info.get("rdns"):
            st.caption(f"Reverse DNS: {info['rdns']}")
        ip_findings = findings[findings["ips"].map(lambda ips: ip in ips)] if not findings.empty else findings
        st.subheader(f"Findings ({len(ip_findings)})")
        for _, row in ip_findings.iterrows():
            st.markdown(
                f"- **[{row['severity']}] {row['title']}** ({row['technique_id']}) - "
                + (anonymize_text(row["explanation"], anon) if anon_on else row["explanation"])
            )
        st.subheader("Session replay")
        events = stats.ip_events(engine, ip)
        st.caption(f"{len(events)} events in order; grouped by attacker session")
        st.dataframe(dd.replay(events, anon if anon_on else None), hide_index=True, width="stretch", height=520)

# ----------------------------------------------------------------------------- indicators
with tabs[6]:
    ind = stats.indicators(engine)
    if ind.empty:
        st.info("No indicators yet - run `honeyintel detect`.")
    else:
        kind = st.selectbox("Type", ["all", *sorted(ind["kind"].unique())])
        view = ind if kind == "all" else ind[ind["kind"] == kind]
        shown = view.assign(value=view["value"].map(lambda v: anonymize_text(str(v), anon) if anon_on else v))
        st.dataframe(
            shown[["kind", "value", "count", "n_sources", "first_seen", "last_seen"]], hide_index=True, width="stretch"
        )
        items = [Indicator.from_row(r) for r in ind.to_dict(orient="records")]
        export = prepare_for_export(items, include_credentials=False, anon_ip=anon if anon_on else None)
        c1, c2 = st.columns(2)
        c1.download_button("Download CSV (no credentials)", to_csv(export), "indicators.csv", "text/csv")
        c2.download_button(
            "Download STIX 2.1 bundle",
            json.dumps(to_stix_bundle(export, cfg.reporting.organization), indent=2),
            "indicators.stix.json",
            "application/json",
        )

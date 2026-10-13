"""Plotly figures for the dashboard, styled from the theme tokens (no Streamlit - unit tested)."""

from __future__ import annotations

from collections.abc import Callable

import numpy as np
import pandas as pd
import plotly.graph_objects as go

from honeyintel.dashboard.theme import MONO, SANS, SEVERITIES, Palette


def _axis(p: Palette) -> dict:
    return {
        "gridcolor": p.grid,
        "linecolor": p.border,
        "zeroline": False,
        "automargin": True,
        "tickfont": {"color": p.muted, "size": 11},
        "title": {"font": {"color": p.muted, "size": 12}},
    }


def style(fig: go.Figure, p: Palette, height: int, legend: bool = True) -> go.Figure:
    """Apply the shared look: transparent canvas, theme fonts/colours, quiet grid, readable hovers."""
    fig.update_layout(
        template="none",
        height=height,
        font={"family": SANS, "size": 13, "color": p.text},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        colorway=list(p.categorical),
        margin={"l": 8, "r": 8, "t": 30 if legend else 8, "b": 8},
        hoverlabel={
            "bgcolor": p.surface,
            "bordercolor": p.border,
            "font": {"family": SANS, "color": p.text, "size": 12},
        },
        showlegend=legend,
        legend={
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.0,
            "xanchor": "left",
            "x": 0,
            "title": {"text": ""},
            "font": {"size": 12, "color": p.muted},
            "bgcolor": "rgba(0,0,0,0)",
        },
        xaxis=_axis(p),
        yaxis=_axis(p),
    )
    return fig


def geo_map(geo: pd.DataFrame, p: Palette, label: Callable[[str], str]) -> go.Figure:
    """Attack sources: one bubble per IP, area proportional to event count."""
    pts = geo.dropna(subset=["latitude", "longitude"])
    events = pts["events"].astype(float)
    sizes = 6 + 22 * np.sqrt(events / events.max()) if not pts.empty else []
    fig = go.Figure(
        go.Scattergeo(
            lat=pts["latitude"],
            lon=pts["longitude"],
            mode="markers",
            marker={"size": sizes, "color": p.primary, "opacity": 0.72, "line": {"width": 1, "color": p.surface}},
            text=[label(ip) for ip in pts["ip"]],
            customdata=np.column_stack(
                [pts["country"].fillna("Unknown"), pts["as_org"].fillna("Unknown network"), events.astype(int)]
            )
            if not pts.empty
            else None,
            hovertemplate="<b>%{text}</b><br>%{customdata[0]}<br>%{customdata[1]}<br>%{customdata[2]:,} events<extra></extra>",
        )
    )
    fig.update_geos(
        projection_type="natural earth",
        showframe=False,
        showcoastlines=False,
        showland=True,
        landcolor=p.land,
        showocean=False,
        showcountries=True,
        countrycolor=p.ocean,
        countrywidth=0.8,
        showlakes=False,
        bgcolor="rgba(0,0,0,0)",
        lataxis_range=[-58, 85],
    )
    style(fig, p, 350, legend=False)
    fig.update_layout(margin={"l": 0, "r": 0, "t": 0, "b": 0})
    return fig


def severity_bars(counts: dict[str, int], p: Palette) -> go.Figure:
    """Findings per severity, critical at the top, each bar labelled with its count."""
    edge = {
        "critical": p.severity["critical"][1],
        "high": p.danger,
        "medium": p.accent,
        "low": p.primary,
        "info": p.neutral,
    }
    order = list(reversed(SEVERITIES))  # plotly draws bottom-up
    fig = go.Figure(
        go.Bar(
            x=[counts.get(s, 0) for s in order],
            y=[s.capitalize() for s in order],
            orientation="h",
            marker={"color": [edge[s] for s in order]},
            text=[counts.get(s, 0) for s in order],
            textposition="outside",
            textfont={"color": p.text, "size": 12},
            cliponaxis=False,
            hovertemplate="%{y}: %{x} findings<extra></extra>",
        )
    )
    style(fig, p, 230, legend=False)
    fig.update_xaxes(showgrid=False, showticklabels=False, range=[0, max(counts.values() or [1]) * 1.18])
    fig.update_yaxes(showgrid=False, tickfont={"color": p.text, "size": 12})
    return fig


def activity(tl: pd.DataFrame, p: Palette) -> go.Figure:
    """Events over time, stacked by sensor with fixed sensor colours."""
    fig = go.Figure()
    for sensor in sorted(tl["sensor"].unique(), key=lambda s: list(p.sensors).index(s) if s in p.sensors else 99):
        sub = tl[tl["sensor"] == sensor].sort_values("bucket")
        color = p.sensors.get(sensor, p.neutral)
        fig.add_trace(
            go.Scatter(
                x=sub["bucket"],
                y=sub["count"],
                name=sensor.upper(),
                mode="lines",
                stackgroup="sensors",
                line={"width": 1.5, "color": color},
                fillcolor=_alpha(color, 0.28),
                hovertemplate=f"{sensor.upper()}: %{{y:,}}<extra></extra>",
            )
        )
    style(fig, p, 280)
    fig.update_layout(hovermode="x unified")
    fig.update_yaxes(title_text="events")
    return fig


def top_bars(
    labels: list[str], counts: list[float], p: Palette, color: str | None = None, mono: bool = True
) -> go.Figure:
    """Horizontal ranking (largest on top) with direct value labels."""
    positions = list(range(len(labels)))  # by position: truncated labels can collide, categories would merge
    fig = go.Figure(
        go.Bar(
            x=list(reversed(counts)),
            y=positions,
            orientation="h",
            marker={"color": color or p.primary},
            texttemplate="%{x:,.0f}",
            textposition="outside",
            textfont={"color": p.muted, "size": 11},
            cliponaxis=False,
            customdata=list(reversed(labels)),
            hovertemplate="%{customdata}: %{x:,}<extra></extra>",
        )
    )
    style(fig, p, 46 + 24 * max(1, len(labels)), legend=False)
    fig.update_xaxes(showgrid=False, showticklabels=False, range=[0, (max(counts) if counts else 1) * 1.15])
    fig.update_yaxes(
        showgrid=False,
        tickmode="array",
        tickvals=positions,
        ticktext=[_clip(v) for v in reversed(labels)],
        tickfont={"family": MONO if mono else SANS, "color": p.text, "size": 12},
    )
    return fig


def campaign_scatter(pts: pd.DataFrame, p: Palette, label: Callable[[str], str]) -> go.Figure:
    """Behavioural projection coloured by campaign; Isolation Forest anomalies ringed."""
    fig = go.Figure()
    campaigns = [c for c in pts["campaign"].unique() if c != "unclustered"] + (
        ["unclustered"] if (pts["campaign"] == "unclustered").any() else []
    )
    for i, campaign in enumerate(campaigns):
        sub = pts[pts["campaign"] == campaign]
        color = p.neutral if campaign == "unclustered" else p.categorical[i % len(p.categorical)]
        fig.add_trace(
            go.Scatter(
                x=sub["x"],
                y=sub["y"],
                mode="markers",
                name=_clip(campaign, 34),  # full name stays in the hover and the campaign list
                marker={"size": 10, "color": color, "line": {"width": 1, "color": p.surface}},
                text=[label(ip) for ip in sub["ip"]],
                customdata=sub["anomaly_score"],
                hovertemplate="<b>%{text}</b><br>" + campaign + "<br>anomaly score %{customdata:.2f}<extra></extra>",
            )
        )
    flagged = pts[pts["status"] == "anomaly"]
    if not flagged.empty:
        fig.add_trace(
            go.Scatter(
                x=flagged["x"],
                y=flagged["y"],
                mode="markers",
                name="Anomaly (Isolation Forest)",
                marker={"symbol": "circle-open", "size": 22, "line": {"width": 2.5}, "color": p.danger},
                hoverinfo="skip",
            )
        )
    # Legend as a 2-column grid under the plot; the figure grows with it so it never scrolls.
    # Axes have no title: the projection's components have no meaning of their own.
    rows = -(-len(fig.data) // 2)
    style(fig, p, 400 + 24 * rows)
    fig.update_layout(
        legend={
            "orientation": "h",
            "x": 0,
            "xanchor": "left",
            "y": -0.02,
            "yanchor": "top",
            "entrywidth": 0.5,
            "entrywidthmode": "fraction",
        },
        margin={"l": 8, "r": 8, "t": 8, "b": 8},
    )
    fig.update_xaxes(showticklabels=False)
    fig.update_yaxes(showticklabels=False)
    return fig


def _alpha(hex_color: str, alpha: float) -> str:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return f"rgba({r},{g},{b},{alpha})"


def _clip(text: str, limit: int = 34) -> str:
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"

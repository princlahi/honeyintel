"""Tiny dependency-free inline SVG charts for self-contained HTML reports."""

from __future__ import annotations

import html
from collections.abc import Sequence
from datetime import datetime

PALETTE = ("#2563eb", "#d97706", "#059669", "#dc2626", "#7c3aed", "#0891b2")


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def hbar_svg(
    labels: Sequence[str], values: Sequence[float], width: int = 640, bar_h: int = 18, color: str = PALETTE[0]
) -> str:
    """Horizontal bar chart (labels left, value at bar end)."""
    if not values:
        return '<p class="muted">No data.</p>'
    label_w = 210
    gap = 6
    vmax = max(values) or 1
    height = len(values) * (bar_h + gap) + gap
    rows = []
    for i, (label, value) in enumerate(zip(labels, values, strict=True)):
        y = gap + i * (bar_h + gap)
        w = max(1.0, (width - label_w - 70) * value / vmax)
        short = label if len(label) <= 32 else label[:31] + "…"
        rows.append(
            f'<text x="{label_w - 8}" y="{y + bar_h * 0.72:.1f}" text-anchor="end" class="lbl">{_esc(short)}</text>'
            f'<rect x="{label_w}" y="{y}" width="{w:.1f}" height="{bar_h}" rx="3" fill="{color}"><title>{_esc(label)}: {value:,.0f}</title></rect>'
            f'<text x="{label_w + w + 6:.1f}" y="{y + bar_h * 0.72:.1f}" class="val">{value:,.0f}</text>'
        )
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" xmlns="http://www.w3.org/2000/svg" class="chart">'
        + "".join(rows)
        + "</svg>"
    )


def columns_svg(
    buckets: Sequence[datetime], values: Sequence[float], width: int = 720, height: int = 170, color: str = PALETTE[0]
) -> str:
    """Vertical column chart for a time series (first/last bucket labelled)."""
    if not values:
        return '<p class="muted">No data.</p>'
    pad_l, pad_b, pad_t = 44, 22, 8
    plot_w, plot_h = width - pad_l - 8, height - pad_b - pad_t
    vmax = max(values) or 1
    n = len(values)
    bw = plot_w / n
    bars = []
    for i, (b, v) in enumerate(zip(buckets, values, strict=True)):
        h = plot_h * v / vmax
        bars.append(
            f'<rect x="{pad_l + i * bw + 0.5:.2f}" y="{pad_t + plot_h - h:.2f}" width="{max(0.6, bw - 1):.2f}" height="{h:.2f}" fill="{color}">'
            f"<title>{_esc(b)}: {v:,.0f}</title></rect>"
        )
    axis = (
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{width - 8}" y2="{pad_t + plot_h}" class="axis"/>'
        f'<text x="{pad_l - 6}" y="{pad_t + 10}" text-anchor="end" class="val">{vmax:,.0f}</text>'
        f'<text x="{pad_l - 6}" y="{pad_t + plot_h}" text-anchor="end" class="val">0</text>'
        f'<text x="{pad_l}" y="{height - 6}" class="lbl">{_esc(str(buckets[0])[:16])}</text>'
        f'<text x="{width - 8}" y="{height - 6}" text-anchor="end" class="lbl">{_esc(str(buckets[-1])[:16])}</text>'
    )
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" xmlns="http://www.w3.org/2000/svg" class="chart">'
        + axis
        + "".join(bars)
        + "</svg>"
    )

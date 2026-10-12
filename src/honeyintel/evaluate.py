"""Score stored detections against a ground-truth labels file.

Evaluation is per source IP and per detection *category* (the ``category``
field of findings, e.g. ``bruteforce``, ``recon``, ``web_exploit``). An IP is
"predicted" for a category if it appears in any finding of that category.

Accepted label formats:

* JSON ``{"ips": {"203.0.113.7": ["bruteforce", "known_bot"], ...}}``
  (values may also be ``{"labels": [...]}`` objects);
* CSV with columns ``ip,labels`` where labels are ``;``-separated.

IPs that appear in the database but not in the labels file are treated as
negatives for every category, so label *all* IPs you care about. Results only
describe the labelled dataset: real-world precision and recall will differ.
"""

from __future__ import annotations

import csv
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import pandas as pd
from sqlalchemy import text
from sqlalchemy.engine import Engine

REAL_WORLD_NOTE = (
    "These numbers describe agreement with the supplied labels only. Labels are a human judgement of what each "
    "IP did; real internet traffic is noisier, attacker tooling changes constantly, and thresholds tuned on one "
    "dataset will not transfer perfectly to another. Treat the metrics as a regression check for the rules, not "
    "as a guarantee of real-world detection performance."
)


@dataclass
class CategoryMetrics:
    """Confusion-matrix based metrics for one category."""

    category: str
    support: int
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def fpr(self) -> float:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self) | {
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "fpr": round(self.fpr, 4),
            "f1": round(self.f1, 4),
        }


def load_labels(path: Path) -> dict[str, set[str]]:
    """Load ``ip -> {categories}`` from JSON or CSV.

    Raises:
        ValueError: if the file has an unsupported structure.
    """
    if path.suffix.lower() == ".csv":
        out: dict[str, set[str]] = {}
        with path.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                if not row.get("ip"):
                    continue
                labels = {x.strip() for x in (row.get("labels") or "").split(";") if x.strip()}
                out.setdefault(row["ip"].strip(), set()).update(labels)
        return out
    doc = json.loads(path.read_text(encoding="utf-8"))
    ips = doc.get("ips") if isinstance(doc, dict) else None
    if not isinstance(ips, dict):
        raise ValueError("labels JSON must contain an 'ips' object")
    out = {}
    for ip, value in ips.items():
        labels = value.get("labels", []) if isinstance(value, dict) else value
        if not isinstance(labels, list):
            raise ValueError(f"labels for {ip} must be a list")
        out[str(ip)] = {str(x) for x in labels}
    return out


def predicted_by_category(engine: Engine) -> dict[str, set[str]]:
    """``category -> {IPs}`` from the stored findings."""
    with engine.connect() as conn:
        df = pd.read_sql_query(text("SELECT category, ips FROM findings"), conn)
    out: dict[str, set[str]] = {}
    for category, ips in zip(df["category"], df["ips"], strict=True):
        out.setdefault(str(category), set()).update(json.loads(ips))
    return out


def all_ips(engine: Engine) -> set[str]:
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(text("SELECT DISTINCT src_ip FROM events"))}


def evaluate(labels: dict[str, set[str]], predicted: dict[str, set[str]], universe: set[str]) -> list[CategoryMetrics]:
    """Per-category metrics over ``universe`` (all IPs considered)."""
    universe = universe | set(labels)
    categories = sorted({c for cats in labels.values() for c in cats})
    results = []
    for cat in categories:
        truth = {ip for ip, cats in labels.items() if cat in cats}
        pred = predicted.get(cat, set()) & universe
        tp = len(truth & pred)
        fp = len(pred - truth)
        fn = len(truth - pred)
        tn = len(universe) - tp - fp - fn
        results.append(CategoryMetrics(cat, len(truth), tp, fp, fn, tn))
    return results


def to_markdown(metrics: list[CategoryMetrics], n_ips: int) -> str:
    """Render metrics as a Markdown table with the real-world caveat."""
    lines = [
        "# Detection evaluation",
        "",
        f"IPs evaluated: {n_ips}",
        "",
        "| Category | Support | TP | FP | FN | Precision | Recall | FPR | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for m in metrics:
        lines.append(
            f"| {m.category} | {m.support} | {m.tp} | {m.fp} | {m.fn} | {m.precision:.2f} | {m.recall:.2f} | {m.fpr:.3f} | {m.f1:.2f} |"
        )
    lines += ["", f"> **Note:** {REAL_WORLD_NOTE}", ""]
    return "\n".join(lines)


def run_evaluation(engine: Engine, labels_path: Path) -> tuple[list[CategoryMetrics], int]:
    """Load labels, compare with stored findings, return (metrics, number of IPs)."""
    labels = load_labels(labels_path)
    universe = all_ips(engine) | set(labels)
    return evaluate(labels, predicted_by_category(engine), universe), len(universe)

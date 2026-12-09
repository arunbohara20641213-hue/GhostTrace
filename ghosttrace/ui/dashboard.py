"""Offline Plotly dashboard rendered in a Qt web view."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

import plotly.graph_objects as go

from ghosttrace.database.storage import Storage

try:
    from PySide6.QtCore import QUrl
    from PySide6.QtWebEngineWidgets import QWebEngineView
except ImportError:
    QUrl = None
    QWebEngineView = object


def build_dashboard_html(database: str | Path, scan_id: int) -> str:
    with Storage(database) as storage:
        files = storage.get_scan_files(scan_id)
        flags = storage.connection.execute(
            "SELECT severity FROM flags WHERE file_id IN (SELECT id FROM files WHERE scan_id = ?)",
            (scan_id,),
        ).fetchall()

    categories = Counter(row["category"] or "other" for row in files)
    sizes = [int(row["size"]) for row in files]
    largest = sorted(files, key=lambda row: int(row["size"]), reverse=True)[:10]

    by_day: defaultdict[str, int] = defaultdict(int)
    for row in files:
        day = datetime.fromtimestamp(float(row["modified"]), UTC).strftime("%Y-%m-%d")
        by_day[day] += 1

    severities = Counter(row["severity"] for row in flags)

    category_fig = go.Figure(
        go.Pie(labels=list(categories), values=list(categories.values()), hole=0.35)
    )
    category_fig.update_layout(title="File types")

    size_fig = go.Figure(go.Histogram(x=sizes, nbinsx=30))
    size_fig.update_layout(title="Size distribution", xaxis_title="Bytes", yaxis_title="Files")

    activity_fig = go.Figure(
        go.Bar(x=list(sorted(by_day)), y=[by_day[key] for key in sorted(by_day)])
    )
    activity_fig.update_layout(
        title="Files modified by day", xaxis_title="Day", yaxis_title="Files"
    )

    largest_fig = go.Figure(
        go.Bar(
            x=[int(row["size"]) for row in largest],
            y=[row["name"] for row in largest],
            orientation="h",
        )
    )
    largest_fig.update_layout(title="Top largest files", yaxis={"autorange": "reversed"})

    severity_fig = go.Figure(go.Bar(x=list(severities), y=[severities[key] for key in severities]))
    severity_fig.update_layout(title="Flags by severity")

    figures = (category_fig, size_fig, activity_fig, largest_fig, severity_fig)
    sections = "".join(
        figure.to_html(include_plotlyjs="inline" if index == 0 else False, full_html=False)
        for index, figure in enumerate(figures)
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<style>body{{margin:0;background:#17191d;color:#eceff4;font-family:Segoe UI,sans-serif}}
.grid{{display:grid;grid-template-columns:repeat(2,minmax(320px,1fr));gap:12px;padding:12px}}
.plot{{background:#21242a;border:1px solid #343840;border-radius:6px;overflow:hidden}}
.plot:first-child{{grid-row:span 2}}
@media(max-width:900px){{.grid{{grid-template-columns:1fr}}}}</style>
</head><body><div class="grid">{sections}</div></body></html>"""


class DashboardWidget(QWebEngineView):
    """Offline Plotly dashboard for one scan."""

    def __init__(self, database: str | Path, scan_id: int):
        if QWebEngineView is object:
            raise RuntimeError("PySide6 UI dependencies are not installed")
        super().__init__()
        html = build_dashboard_html(database, scan_id)
        self.setHtml(html, QUrl("about:blank"))

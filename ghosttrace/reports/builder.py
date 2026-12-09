"""Build self-contained HTML investigation reports."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ghosttrace import __version__
from ghosttrace.database.storage import Storage
from ghosttrace.ui.dashboard import build_dashboard_html

REPORT_HASH_PLACEHOLDER = "__GHOSTTRACE_REPORT_HASH__"


def report_integrity_hash(content: str) -> str:
    """Hash canonical report content with the hash field fixed to a placeholder."""
    canonical = re.sub(
        r'<span id="report-integrity-hash">[0-9a-f]{64}</span>',
        f'<span id="report-integrity-hash">{REPORT_HASH_PLACEHOLDER}</span>',
        content,
    )
    canonical = canonical.replace(REPORT_HASH_PLACEHOLDER, "")
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_report_integrity(content: str) -> str | None:
    """Return the embedded digest when valid, otherwise None."""
    match = re.search(r'<span id="report-integrity-hash">([0-9a-f]{64})</span>', content)
    if match is None:
        return None
    return match.group(1) if report_integrity_hash(content) == match.group(1) else None


def build_html_report(
    database: str | Path,
    scan_id: int,
    *,
    case_name: str,
    output_path: str | Path | None = None,
) -> str:
    with Storage(database) as storage:
        summary = storage.get_scan_summary(scan_id)
        if summary is None:
            raise ValueError(f"Unknown scan id: {scan_id}")

        files = storage.get_scan_files(scan_id)
        flags = storage.connection.execute(
            "SELECT f.path, f.name, g.rule, g.severity, g.detail "
            "FROM flags g JOIN files f ON f.id = g.file_id "
            "WHERE f.scan_id = ? ORDER BY g.severity DESC, g.rule, f.path",
            (scan_id,),
        ).fetchall()

    template_dir = Path(__file__).with_name("templates")
    environment = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = environment.get_template("report.html.j2")

    dashboard_html = build_dashboard_html(database, scan_id)
    rendered = template.render(
        case_name=case_name,
        tool_version=__version__,
        scan_id=scan_id,
        scan_time=summary["finished_at"] or summary["started_at"],
        root_path=summary["root_path"],
        file_count=len(files),
        total_bytes=summary["total_bytes"],
        flags=[dict(row) for row in flags],
        dashboard_html=dashboard_html,
        report_hash=REPORT_HASH_PLACEHOLDER,
    )

    integrity_hash = report_integrity_hash(rendered)
    final_report = rendered.replace(REPORT_HASH_PLACEHOLDER, integrity_hash)

    if output_path is not None:
        Path(output_path).expanduser().write_text(final_report, encoding="utf-8")
    return final_report

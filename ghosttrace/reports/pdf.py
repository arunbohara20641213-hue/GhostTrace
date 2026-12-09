"""PDF export for generated HTML reports using Qt WebEngine."""

from __future__ import annotations

import sys
from pathlib import Path


class PdfExportError(RuntimeError):
    """Raised when HTML cannot be loaded or printed."""


def html_file_to_pdf(
    html_path: str | Path,
    pdf_path: str | Path,
    *,
    timeout_ms: int = 30_000,
) -> Path:
    """Print a local HTML file to PDF with QWebEnginePage."""
    try:
        from PySide6.QtCore import QEventLoop, QMarginsF, QTimer, QUrl
        from PySide6.QtGui import QPageLayout, QPageSize
        from PySide6.QtWebEngineCore import QWebEnginePage
        from PySide6.QtWidgets import QApplication
    except ImportError as error:
        raise PdfExportError("PySide6 UI dependencies are not installed") from error

    html_file = Path(html_path).expanduser().resolve()
    pdf_file = Path(pdf_path).expanduser().resolve()
    if not html_file.is_file():
        raise FileNotFoundError(html_file)
    pdf_file.parent.mkdir(parents=True, exist_ok=True)

    app = QApplication.instance() or QApplication([sys.argv[0]])
    page = QWebEnginePage(app)
    loop = QEventLoop()
    timer = QTimer()
    timer.setSingleShot(True)
    status: dict[str, bool | str] = {"loaded": False, "printed": False}

    def on_load_finished(success: bool) -> None:
        status["loaded"] = success
        if not success:
            loop.quit()
            return

        layout = QPageLayout(
            QPageSize(QPageSize.PageSizeId.A4),
            QPageLayout.Orientation.Portrait,
            QMarginsF(10.0, 10.0, 10.0, 10.0),
        )
        page.printToPdf(str(pdf_file), layout)

        def check_file() -> None:
            if pdf_file.is_file() and pdf_file.stat().st_size > 0:
                status["printed"] = True
                poll.stop()
                loop.quit()

        poll = QTimer()
        poll.timeout.connect(check_file)
        poll.start(100)

    def on_timeout() -> None:
        status["error"] = "Timed out"
        loop.quit()

    timer.timeout.connect(on_timeout)
    page.loadFinished.connect(on_load_finished)
    timer.start(timeout_ms)
    page.load(QUrl.fromLocalFile(str(html_file)))
    loop.exec()
    timer.stop()
    page.deleteLater()

    if status.get("error"):
        raise PdfExportError(str(status["error"]))
    if status.get("loaded") is not True:
        raise PdfExportError("HTML page could not be loaded")
    if status.get("printed") is not True or not pdf_file.is_file():
        raise PdfExportError("PDF file was not created")
    return pdf_file

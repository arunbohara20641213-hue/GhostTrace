"""PySide6 main window shell for GhostTrace."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QThread
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QLabel,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ghosttrace.ui.dashboard import DashboardWidget
from ghosttrace.ui.explorer import ExplorerWidget
from ghosttrace.ui.workers import ScanWorker


def apply_theme(app: QApplication) -> None:
    theme_path = Path(__file__).with_name("theme.qss")
    app.setStyleSheet(theme_path.read_text(encoding="utf-8"))


class MainWindow(QMainWindow):
    """Minimal responsive shell with drag-and-drop folder selection."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("GhostTrace")
        self.setAcceptDrops(True)
        self.worker_thread: QThread | None = None

        central = QWidget(self)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(24, 24, 24, 24)

        self.folder_label = QLabel("Drop a folder here or choose a folder")
        self.folder_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.choose_button = QPushButton("Choose Folder")
        self.choose_button.clicked.connect(self.choose_folder)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)

        self.status_label = QLabel("Ready")
        self.explorer: ExplorerWidget | None = None

        layout.addWidget(self.folder_label)
        layout.addWidget(self.choose_button)
        layout.addWidget(self.progress)
        layout.addWidget(self.status_label)
        self.setCentralWidget(central)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:
        urls = event.mimeData().urls()
        if urls:
            folder = Path(urls[0].toLocalFile())
            if folder.is_dir():
                self.start_scan(folder)

    def choose_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder")
        if folder:
            self.start_scan(Path(folder))

    def start_scan(self, folder: Path) -> None:
        if self.worker_thread is not None and self.worker_thread.isRunning():
            self.status_label.setText("A scan is already running")
            return

        database = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        database = database / "GhostTrace" / "ghosttrace.sqlite3"

        self.folder_label.setText(str(folder))
        self.status_label.setText("Scanning...")
        self.progress.setVisible(True)

        self.worker_thread = QThread(self)
        self.worker = ScanWorker(folder, database)
        self.worker.moveToThread(self.worker_thread)
        self.worker_thread.started.connect(self.worker.run)
        self.worker.progress.connect(self._on_progress)
        self.worker.error.connect(self._on_error)
        self.worker.finished.connect(self._on_finished)
        self.worker.finished.connect(self.worker_thread.quit)
        self.worker_thread.start()

    def _on_progress(self, count: int, path: str) -> None:
        self.status_label.setText(f"Scanning {count}: {path}")

    def _on_error(self, message: str) -> None:
        self.status_label.setText(f"Error: {message}")

    def _on_finished(self, scan_id: int, file_count: int, total_bytes: int) -> None:
        self.progress.setVisible(False)
        if scan_id:
            self.status_label.setText(
                f"Scan {scan_id} complete: {file_count} files, {total_bytes} bytes"
            )
            if self.explorer is not None:
                self.explorer.close()
            database = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
            database = database / "GhostTrace" / "ghosttrace.sqlite3"
            self.explorer = ExplorerWidget(database, scan_id)
            dashboard = DashboardWidget(database, scan_id)
            tabs = QTabWidget()
            tabs.addTab(self.explorer, "Explorer")
            tabs.addTab(dashboard, "Dashboard")
            self.setCentralWidget(tabs)


def main() -> int:
    app = QApplication(sys.argv)
    apply_theme(app)
    window = MainWindow()
    window.resize(640, 360)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

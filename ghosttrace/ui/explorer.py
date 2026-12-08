"""Lazy file explorer widgets for completed scans."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QSplitter,
    QTableView,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ghosttrace.database.storage import Storage


class FileTableModel(QAbstractTableModel):
    """Page files from SQLite instead of materializing the full result set."""

    columns = ("Name", "Path", "Size", "Extension", "Type", "Category", "Modified", "Hidden")
    page_size = 200

    def __init__(self, database: str | Path, scan_id: int):
        super().__init__()
        self.storage = Storage(database)
        self.scan_id = scan_id
        self.row_count = int(
            self.storage.connection.execute(
                "SELECT COUNT(*) FROM files WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()[0]
        )
        self._page_cache: dict[int, list] = {}

    def close(self) -> None:
        self.storage.close()

    def rowCount(self, parent: QModelIndex | None = None) -> int:
        return 0 if parent is not None and parent.isValid() else self.row_count

    def columnCount(self, parent: QModelIndex | None = None) -> int:
        return 0 if parent is not None and parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole:
            if orientation == Qt.Orientation.Horizontal:
                return self.columns[section]
        return None

    def _load_page(self, row: int) -> tuple[list, int]:
        page = row // self.page_size
        if page not in self._page_cache:
            offset = page * self.page_size
            rows = self.storage.connection.execute(
                "SELECT * FROM files WHERE scan_id = ? ORDER BY path LIMIT ? OFFSET ?",
                (self.scan_id, self.page_size, offset),
            ).fetchall()
            self._page_cache[page] = rows
        return self._page_cache[page], row % self.page_size

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid() or index.row() >= self.row_count:
            return None

        page, page_index = self._load_page(index.row())
        if page_index >= len(page):
            return None
        row = page[page_index]
        values = (
            row["name"],
            row["path"],
            int(row["size"]),
            row["ext"],
            row["detected_type"] or "Unknown",
            row["category"] or "other",
            float(row["modified"]),
            bool(row["is_hidden"]),
        )

        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            value = values[index.column()]
            return (
                str(value).lower()
                if index.column() == 7 and role == Qt.ItemDataRole.DisplayRole
                else value
            )
        if role == Qt.ItemDataRole.TextAlignmentRole and index.column() == 2:
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        if role == Qt.ItemDataRole.BackgroundRole:
            if bool(row["is_hidden"]):
                return QColor("#332d1f")
        return None

    def file_id_at(self, row: int) -> int | None:
        page, page_index = self._load_page(row)
        if page_index >= len(page):
            return None
        return int(page[page_index]["id"])


class FileFilterProxy(QSortFilterProxyModel):
    def set_filter(self, text: str) -> None:
        self.setFilterFixedString(text)
        self.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)


class ExplorerWidget(QWidget):
    """Table plus metadata/flag detail pane."""

    def __init__(self, database: str | Path, scan_id: int):
        super().__init__()
        self.model = FileTableModel(database, scan_id)
        self.proxy = FileFilterProxy()
        self.proxy.setSourceModel(self.model)

        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.selectionModel().currentChanged.connect(self._selection_changed)

        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setPlainText("Select a file to inspect metadata and flags.")

        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setSizes([700, 300])

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(splitter)

    def closeEvent(self, event) -> None:
        self.model.close()
        super().closeEvent(event)

    def _selection_changed(self, current, _previous) -> None:
        if not current.isValid():
            return
        source_row = self.proxy.mapToSource(current).row()
        file_id = self.model.file_id_at(source_row)
        if file_id is None:
            return

        metadata = self.model.storage.connection.execute(
            'SELECT "key", value FROM metadata WHERE file_id = ? ORDER BY "key"',
            (file_id,),
        ).fetchall()
        flags = self.model.storage.connection.execute(
            "SELECT rule, severity, detail FROM flags WHERE file_id = ? ORDER BY severity, rule",
            (file_id,),
        ).fetchall()

        lines = ["Metadata"]
        lines.extend(
            f"{row['key']}: {row['value']}" if row["value"] else str(row["key"]) for row in metadata
        )
        if not metadata:
            lines.append("No metadata")

        lines.append("")
        lines.append("Flags")
        lines.extend(f"[{row['severity']}] {row['rule']}: {row['detail']}" for row in flags)
        if not flags:
            lines.append("No flags")
        self.detail.setPlainText("\n".join(lines))

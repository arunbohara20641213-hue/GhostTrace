# GhostTrace

GhostTrace is an offline file investigation tool. The CLI and core engine are usable without the optional desktop UI.

## Install

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
# Optional desktop UI and reports
python -m pip install -e ".[ui,reports]"
pre-commit install
```

## Scan a folder

```powershell
ghosttrace scan C:\Evidence
ghosttrace scan C:\Evidence --db .\case.sqlite3
```

The default SQLite database is stored in the operating system's user-data directory. A scan records file metadata, SHA-256 hashes, detected file types, and traversal errors. Symlinks are not followed.

## Analysis commands

```powershell
ghosttrace dupes
ghosttrace timeline --bucket day
ghosttrace diff 1 2
ghosttrace report 1 --case-name "Example Case" --output .\case.html --pdf .\case.pdf
```

## Desktop UI

Install the UI extra and launch GhostTrace:

```powershell
python -m pip install -e ".[ui]"
ghosttrace-ui
```

The main window supports drag-and-drop folder selection, background `QThread` scans, an SQLite-backed lazy file explorer, and an offline Plotly dashboard.

## Architecture

```text
UI (PySide6) ─────┐
CLI (argparse) ───┼──> Core engine ──> SQLite
Reports (Jinja2) ─┘
```

The core package has no UI or report imports. Optional UI/report dependencies can be installed separately.

## How duplicate finding works

1. Files are grouped by size, so no disk bytes are hashed for unique sizes.
2. Same-size candidates are hashed only for their first 4 KiB.
3. Only files with matching partial hashes receive a full SHA-256 read.
4. Exact full-hash matches are returned as duplicate groups with wasted-byte totals.

Empty files are duplicates because they have no bytes to hash.

## Build a standalone executable

```powershell
python -m pip install -e ".[packaging,ui,reports]"
python -m PyInstaller --clean --noconfirm build.spec
```

The executable is written to `dist/ghosttrace/` by the PyInstaller spec.
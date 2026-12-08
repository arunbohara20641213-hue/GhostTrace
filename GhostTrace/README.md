# GhostTrace

GhostTrace is an offline file investigation tool. The CLI and core engine are usable without the optional desktop UI.

## Install

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
pre-commit install
```

## Scan a folder

```powershell
ghosttrace scan C:\Evidence
ghosttrace scan C:\Evidence --db .\case.sqlite3
```

The default SQLite database is stored in the operating system's user-data directory. A scan records file metadata, SHA-256 hashes, detected file types, and traversal errors. Symlinks are not followed.

## Architecture

```text
CLI (argparse) ──> core engine ──> SQLite
UI (optional) ───┘
Reports (optional) ──────────────┘
```

The core package does not import UI or report dependencies. Analysis features and the desktop interface will be added in later releases.
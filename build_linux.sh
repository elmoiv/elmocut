#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Prefer project virtualenv if present
if [[ -x "$SCRIPT_DIR/.venv/bin/python" ]]; then
    PYTHON="$SCRIPT_DIR/.venv/bin/python"
else
    PYTHON="$(command -v python3 || command -v python)"
fi

# Regenerate PyQt6 UI modules if pyuic6 is installed and any .ui file is newer
PYUIC6=""
if [[ -x "$SCRIPT_DIR/.venv/bin/pyuic6" ]]; then
    PYUIC6="$SCRIPT_DIR/.venv/bin/pyuic6"
elif command -v pyuic6 >/dev/null 2>&1; then
    PYUIC6="$(command -v pyuic6)"
fi

if [[ -n "$PYUIC6" ]]; then
    for ui_file in "$SCRIPT_DIR"/exe/*.ui; do
        [[ -f "$ui_file" ]] || continue
        base="$(basename "$ui_file" .ui)"
        out_file="$SCRIPT_DIR/src/ui/${base}.py"
        if [[ ! -f "$out_file" || "$ui_file" -nt "$out_file" ]]; then
            echo "Updating UI: ${base}.py"
            "$PYUIC6" "$ui_file" -o "$out_file"
        fi
    done
fi

if ! "$PYTHON" -m PyInstaller --version >/dev/null 2>&1; then
    echo "Error: PyInstaller is not installed in $PYTHON." >&2
    echo "Install it with: $PYTHON -m pip install pyinstaller" >&2
    exit 1
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "Error: dpkg-deb not found (required to build .deb package)." >&2
    exit 1
fi

exec "$PYTHON" "$SCRIPT_DIR/build.py" "$@"

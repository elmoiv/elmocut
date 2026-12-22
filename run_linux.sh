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

NO_ELEVATE=0
APP_ARGS=()
for arg in "$@"; do
    if [[ "$arg" == "--no-elevate" ]]; then
        NO_ELEVATE=1
    else
        APP_ARGS+=("$arg")
    fi
done

has_caps() {
    local real_bin caps
    real_bin="$(readlink -f "$PYTHON")"
    if command -v getcap >/dev/null 2>&1; then
        caps="$(getcap "$real_bin" 2>/dev/null || true)"
        [[ "$caps" == *"cap_net_raw"* && "$caps" == *"cap_net_admin"* ]]
        return $?
    fi
    return 1
}

if [[ "$EUID" -ne 0 && "$NO_ELEVATE" -eq 0 ]] && ! has_caps; then
    ENV_VARS=()
    for var in DISPLAY WAYLAND_DISPLAY XAUTHORITY XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS QT_QPA_PLATFORM QT_QPA_PLATFORMTHEME XDG_CURRENT_DESKTOP XDG_CONFIG_HOME ELMOCUT_CONFIG_DIR; do
        if [[ -n "${!var:-}" ]]; then
            ENV_VARS+=("${var}=${!var}")
        fi
    done

    # Without an interactive TTY (e.g. desktop launcher / autostart), prefer pkexec
    if [[ ! -t 0 ]] && command -v pkexec >/dev/null 2>&1; then
        echo "Launching elmoCut with root privileges via pkexec..."
        exec pkexec env "${ENV_VARS[@]}" "$PYTHON" "$SCRIPT_DIR/src/elmocut.py" "${APP_ARGS[@]}"
    elif command -v sudo >/dev/null 2>&1; then
        echo "Launching elmoCut with root privileges via sudo..."
        exec sudo -E env "${ENV_VARS[@]}" "$PYTHON" "$SCRIPT_DIR/src/elmocut.py" "${APP_ARGS[@]}"
    elif command -v pkexec >/dev/null 2>&1; then
        echo "Launching elmoCut with root privileges via pkexec..."
        exec pkexec env "${ENV_VARS[@]}" "$PYTHON" "$SCRIPT_DIR/src/elmocut.py" "${APP_ARGS[@]}"
    else
        echo "Warning: neither sudo nor pkexec found; launching without elevation." >&2
    fi
fi

exec "$PYTHON" "$SCRIPT_DIR/src/elmocut.py" "${APP_ARGS[@]}"

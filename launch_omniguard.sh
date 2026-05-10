#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
RUNNER="$APP_DIR/run_kali.sh"

chmod +x "$RUNNER" >/dev/null 2>&1 || true

if [ "$(id -u)" -eq 0 ]; then
  exec "$RUNNER"
fi

if command -v pkexec >/dev/null 2>&1; then
  exec pkexec env DISPLAY="${DISPLAY:-:0}" XAUTHORITY="${XAUTHORITY:-$HOME/.Xauthority}" "$RUNNER"
fi

if command -v x-terminal-emulator >/dev/null 2>&1; then
  exec x-terminal-emulator -e bash -lc "sudo '$RUNNER'"
fi

exec "$RUNNER"
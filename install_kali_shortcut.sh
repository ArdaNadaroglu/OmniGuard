#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
DESKTOP_DIR="${XDG_DESKTOP_DIR:-$HOME/Desktop}"
APPS_DIR="$HOME/.local/share/applications"
ICON_PATH="$APP_DIR/omniguard/assets/omniguard_logo.png"
if [ ! -f "$ICON_PATH" ]; then
  ICON_PATH="$APP_DIR/omniguard/assets/omniguard_logo.svg"
fi

mkdir -p "$DESKTOP_DIR" "$APPS_DIR"
chmod +x "$APP_DIR/run_kali.sh" "$APP_DIR/launch_omniguard.sh"

create_desktop_file() {
  local target="$1"
  cat > "$target" <<EOF
[Desktop Entry]
Type=Application
Name=OmniGuard
Comment=Cyber Security Operations Center
Exec=$APP_DIR/launch_omniguard.sh
Icon=$ICON_PATH
Terminal=false
Categories=Network;Security;System;
StartupNotify=true
EOF
  chmod +x "$target"
  gio set "$target" metadata::trusted true >/dev/null 2>&1 || true
}

create_desktop_file "$APPS_DIR/omni-guard.desktop"
create_desktop_file "$DESKTOP_DIR/OmniGuard.desktop"

echo "OmniGuard kısayolu oluşturuldu: $DESKTOP_DIR/OmniGuard.desktop"
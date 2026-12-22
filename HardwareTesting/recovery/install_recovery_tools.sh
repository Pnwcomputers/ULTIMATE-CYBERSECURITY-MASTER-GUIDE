#!/usr/bin/env bash
# Set up the PNWC Recovery Console on Manjaro / Arch:
#   bash install_recovery_tools.sh                  # packages, shortcut, self-test
#   bash install_recovery_tools.sh --shortcut-only  # launcher and desktop icon, no sudo
# Every package comes from the official repositories. Run as your normal user.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -eq 0 ]; then
  echo "Run this as your normal user; it asks for sudo when it needs it." >&2
  exit 1
fi

install_shortcut() {
  local launcher="$HOME/.local/bin/pnwc-recovery"
  local entry="$HOME/.local/share/applications/pnwc-recovery.desktop"
  local desktop
  desktop="$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")"
  mkdir -p "$(dirname "$launcher")" "$(dirname "$entry")"

  cat > "$launcher" <<EOF
#!/usr/bin/env bash
# Start the PNWC Recovery Console. Reports: ~/Documents/recovery_sessions
sudo python3 "$HERE/recovery_menu.py" "\$@"
status=\$?
echo
read -rp "Recovery console closed. Press Enter to close this window..." _
exit "\$status"
EOF
  chmod 755 "$launcher"

  cat > "$entry" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=PNWC Recovery Console
Comment=Recover data from Windows, macOS, Linux and camera drives
Exec=xfce4-terminal --title="PNWC Recovery Console" --maximize -x $launcher
Icon=drive-harddisk
Terminal=false
Categories=System;
EOF
  if [ -d "$desktop" ]; then
    install -m 755 "$entry" "$desktop/pnwc-recovery.desktop"
    # Xfce only starts desktop launchers whose checksum has been trusted.
    gio set -t string "$desktop/pnwc-recovery.desktop" metadata::xfce-exe-checksum \
      "$(sha256sum "$desktop/pnwc-recovery.desktop" | cut -d' ' -f1)" 2>/dev/null || true
  fi
  echo "Shortcut installed: PNWC Recovery Console"
}

if [ "${1:-}" = "--shortcut-only" ]; then
  install_shortcut
  exit 0
fi

if ! command -v pacman >/dev/null 2>&1; then
  echo "This installer needs a Manjaro / Arch system with pacman." >&2
  exit 1
fi

# ddrescue: imaging. testdisk: TestDisk and PhotoRec. sleuthkit: deleted files and APFS.
# ntfsprogs, mtools: build the self-test's practice drive. The rest are usually present.
if ! sudo pacman -S --needed \
  ddrescue testdisk sleuthkit ntfs-3g ntfsprogs mtools rsync smartmontools \
  cryptsetup lvm2 btrfs-progs xfsprogs exfatprogs dosfstools e2fsprogs; then
  echo "Package install failed. If files were 'not found' (404), update first: sudo pacman -Syu" >&2
  exit 1
fi

install_shortcut
sudo python3 "$HERE/recovery_selftest.py"

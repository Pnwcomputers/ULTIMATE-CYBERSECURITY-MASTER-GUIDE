#!/usr/bin/env bash
# Turn Plasma's on-screen keyboard fully on or off. When off, it can't pop up by itself.
# Needs KDE Plasma 6 on Wayland and the plasma-keyboard package.
set -u
KEYBOARD=(org.kde.KWin /VirtualKeyboard org.kde.kwin.VirtualKeyboard)
LAUNCHER=/usr/share/applications/org.kde.plasma.keyboard.desktop
[ -e "$LAUNCHER" ] || { echo "Install plasma-keyboard first" >&2; exit 1; }

available() { [ "$(busctl --user get-property "${KEYBOARD[@]}" available 2>/dev/null)" = "b true" ]; }
set_keyboard() { kwriteconfig6 --notify --file kwinrc --group Wayland --key InputMethod "$@"; }

if available; then
  set_keyboard --delete
else
  set_keyboard --delete     # writing the same value again would not notify KWin
  set_keyboard "$LAUNCHER"
  for _ in {1..10}; do available && break; sleep 0.3; done
  sleep 0.5
  busctl --user call "${KEYBOARD[@]}" forceActivate >/dev/null
fi

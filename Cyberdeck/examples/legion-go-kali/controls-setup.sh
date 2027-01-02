#!/usr/bin/env bash
# Lets the person logged in at the screen use the Legion Go controller's settings channel. Run: sudo bash controls-setup.sh
# Undo: sudo rm /etc/udev/rules.d/70-legion-go-controls.rules
[ "$(id -u)" = 0 ] || { echo "Run it with sudo"; exit 1; }
cat > /etc/udev/rules.d/70-legion-go-controls.rules <<'R'
# Only interface 2 of the Legion Go controllers (lights, touchpad switch). Not the keyboard or other devices.
SUBSYSTEM=="hidraw", DEVPATH=="*:1.2/0003:17EF:61E[BCDE].*/hidraw/hidraw*", TAG+="uaccess"
R
udevadm control --reload && udevadm trigger --action=add --subsystem-match=hidraw && udevadm settle && echo "Done. Now run legion_controls.py."

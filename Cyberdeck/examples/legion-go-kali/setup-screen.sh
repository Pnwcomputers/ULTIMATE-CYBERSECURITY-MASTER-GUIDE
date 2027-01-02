#!/usr/bin/env bash
# Screen rotation, and a login screen that is the right way up. Run: sudo bash setup-screen.sh
# Undo:  sudo bash setup-screen.sh undo     (also works over SSH if the login screen has trouble)
set -u
[ "$(id -u)" = 0 ] || { echo "Run it with sudo"; exit 1; }
U=${SUDO_USER:-}; [ -n "$U" ] && [ "$U" != root ] || { echo "Run it with sudo from your own account"; exit 1; }
H=$(getent passwd "$U" | cut -d: -f6)
CONF=/etc/sddm.conf.d/20-legion-go.conf; HWDB=/etc/udev/hwdb.d/61-legion-go-sensor.hwdb
GUARD=/usr/local/sbin/legion-go-login-guard; UNIT=/etc/systemd/system/legion-go-login-guard.service
OUT=/var/lib/sddm/.config/kwinoutputconfig.json
# udev only looks for a new map every few seconds, so restart it rather than trigger too early
reload_sensor(){ systemd-hwdb update && systemctl restart systemd-udevd && sleep 1 && udevadm trigger --action=change --subsystem-match=iio && udevadm settle && systemctl restart iio-sensor-proxy; }

if [ "${1:-}" = undo ]; then
  systemctl disable legion-go-login-guard.service 2>/dev/null
  rm -rf /var/lib/legion-go; rm -f "$CONF" "$CONF.disabled" "$HWDB" "$GUARD" "$UNIT" "$OUT"; systemctl daemon-reload; reload_sensor
  echo "Removed. The old login screen returns at the next restart."; exit 0
fi

grep -qx 83E1 /sys/class/dmi/id/product_name || { echo "This is only for the original Legion Go (83E1)."; exit 1; }
for f in /usr/bin/kwin_wayland /usr/bin/sddm-greeter-qt6 /usr/bin/plasma-keyboard "$H/.config/kwinoutputconfig.json"; do [ -e "$f" ] || { echo "Missing: $f. Nothing was changed."; exit 1; }; done

echo "1) Motion sensor"
DEV=; for n in /sys/bus/iio/devices/iio:device*/name; do [ "$(cat "$n")" = accel_3d ] && DEV=$(dirname "$n"); done
ROTATE=0
if [ -n "$DEV" ]; then
  read -rp "   Hold the Legion Go the normal way (landscape, screen facing you), then press Enter "
  x=$(cat "$DEV/in_accel_x_raw"); y=$(cat "$DEV/in_accel_y_raw"); echo "   reading: x=$x y=$y"
  if [ "$x" -ge 5 ] && [ "${y#-}" -le 3 ]; then
    printf '%s\n' "# The stock map for this device is a quarter turn off" "sensor:modalias:platform:HID-SENSOR-200073:dmi:*:svnLENOVO:pn83E1:*" " ACCEL_MOUNT_MATRIX=1, 0, 0; 0, 1, 0; 0, 0, 1" > "$HWDB"
    reload_sensor
    if udevadm info "$DEV" | grep -q 'ACCEL_MOUNT_MATRIX=1, 0, 0; 0, 1, 0; 0, 0, 1'; then ROTATE=1; echo "   OK"
    else echo "   The new map wasn't picked up, so rotation stays off."; rm -f "$HWDB"; reload_sensor; fi
  else
    echo "   That isn't what I expected, so rotation stays off. Landscape still works."
  fi
else echo "   No sensor found, so rotation stays off."; fi

echo "2) Login screen"
TMP=$(mktemp) || exit 1; trap 'rm -f "$TMP"' EXIT
if ! python3 -I - "$H/.config/kwinoutputconfig.json" "$TMP" "$ROTATE" <<'P'
import json, sys
src, out, rotate = sys.argv[1:]
d = json.load(open(src)); screens = [o for part in d if part.get("name") == "outputs" for o in part["data"] if o.get("connectorName") == "eDP-1"]
if not screens: sys.exit("   The built-in screen isn't in your Plasma settings")
for o in screens:
    o["transform"] = "Rotated90"; o["autoRotation"] = "Always" if rotate == "1" else "Never"; o["brightness"] = max(0.4, o.get("brightness", 1))
json.dump(d, open(out, "w"))
P
then echo "   FAILED. The login screen wasn't changed."; exit 1; fi
# written as sddm, not root, because sddm owns that folder
runuser -u sddm -- sh -c 'umask 077; mkdir -p "${1%/*}" && rm -f "$1" && cat > "$1"' sh "$OUT" < "$TMP" || { echo "   FAILED. The login screen wasn't changed."; exit 1; }

# If the new login screen doesn't start, go back to the old one by itself.
cat > "$GUARD" <<'G'
#!/usr/bin/env bash
# Runs once per start. Removes the Legion Go login settings if no login screen or desktop appears.
CONF=/etc/sddm.conf.d/20-legion-go.conf
[ -e "$CONF" ] || exit 0
for _ in $(seq 1 15); do
  sleep 3
  pgrep -u sddm -f sddm-greeter >/dev/null && { sleep 5; pgrep -u sddm -f sddm-greeter >/dev/null && exit 0; }
  loginctl list-sessions --no-legend | grep -E ' seat0 .* user ' >/dev/null && exit 0
done
logger -t legion-go-login-guard "No login screen appeared. Going back to the old one."
mkdir -p /var/lib/legion-go; mv "$CONF" /var/lib/legion-go/login-settings-that-failed.conf; systemctl restart sddm     # SDDM reads every file in its folder, so move it right out
G
chmod 755 "$GUARD"
cat > "$UNIT" <<G
[Unit]
Description=Fall back to the standard login screen if the Legion Go one fails
After=sddm.service
[Service]
Type=exec
ExecStart=$GUARD
[Install]
WantedBy=graphical.target
G
systemctl daemon-reload && systemctl enable legion-go-login-guard.service 2>/dev/null || { echo "   FAILED to set up the safety net. The login screen wasn't changed."; rm -f "$OUT"; exit 1; }
mkdir -p /etc/sddm.conf.d
cat > "$CONF" <<'C'
[General]
DisplayServer=wayland
GreeterEnvironment=QT_WAYLAND_SHELL_INTEGRATION=layer-shell
[Wayland]
CompositorCommand=kwin_wayland --drm --no-lockscreen --no-global-shortcuts --locale1 --inputmethod plasma-keyboard
C
echo "   OK, from the next restart"
[ "$ROTATE" = 1 ] && echo && echo "Rotation is ready. Turn it on without sudo: kscreen-doctor output.eDP-1.autoRotatePolicy.always"
echo "If the login screen has trouble, it goes back by itself after about a minute."

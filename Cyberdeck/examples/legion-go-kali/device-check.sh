#!/usr/bin/env bash
# Read-only check of a handheld running Kali. Changes nothing.
set -u
check() { local label=$1; shift; if "$@" >/dev/null 2>&1; then echo "  OK    $label"; else echo "  LOOK  $label"; fi; }
on_at_boot() { systemctl is-active -q "$1" && systemctl is-enabled -q "$1"; }
no_failed() { [ -z "$(systemctl --failed --no-legend)" ]; }
encrypted() { lsblk -rno TYPE | grep -qx crypt; }
space_left() { [ "$(df --output=pcent / | tail -1 | tr -dc 0-9)" -lt 85 ]; }
only_ssh() { ! ss -Htln | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|100\.|\[fd7a:)|:22$' | grep -q .; }

check "Bluetooth running and starts with Kali" on_at_boot bluetooth
check "SSH running and starts with Kali" on_at_boot ssh
command -v tailscale >/dev/null && check "Tailscale running and starts with Kali" on_at_boot tailscaled
check "No failed services" no_failed
check "No restart waiting" test ! -e /run/reboot-required
check "Hardening loaded" grep -qx 0 /proc/sys/net/ipv4/conf/all/accept_redirects
check "Drive below 85% full" space_left
check "An encrypted volume is in use" encrypted
check "No TCP ports open to the network except SSH" only_ssh
for battery in /sys/class/power_supply/BAT*; do
  [ -r "$battery/capacity" ] && echo "  Battery: $(cat "$battery/capacity")% $(cat "$battery/status")"
done
exit 0

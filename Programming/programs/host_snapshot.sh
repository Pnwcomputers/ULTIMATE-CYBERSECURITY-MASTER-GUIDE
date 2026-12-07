#!/usr/bin/env bash
# host_snapshot.sh - read-only Linux health and exposure snapshot as one JSON document.
#
# Collects: identity, kernel, uptime/load, memory, filesystem usage, listening
# TCP/UDP sockets, failed systemd units, pending-reboot marker and package
# update count where the tool exists. Changes nothing on the host.
#
# Why Bash here: every fact comes from a standard command (ss, df, systemctl)
# or /proc, and Bash is present on almost every Linux box you will touch.
# Why jq: building JSON by string concatenation breaks on quotes and newlines;
# jq --arg/--argjson escapes values correctly.
#
# Usage:
#   ./host_snapshot.sh                    # JSON to stdout
#   ./host_snapshot.sh -o snapshots/      # also save <host>-<UTC time>.json there
#   ./host_snapshot.sh -w 85              # warn when a filesystem is >= 85% used
#
# Exit status: 0 = collected, 1 = warnings present (disk/failed units/reboot),
#              2 = usage or missing dependency.

set -Eeuo pipefail
IFS=$'\n\t'
readonly SCRIPT_NAME=${0##*/}
readonly SCHEMA_VERSION=1

out_dir=""
disk_warn=90

usage() {
  cat <<EOF
Usage: $SCRIPT_NAME [-o DIR] [-w PERCENT] [-h]
  -o DIR      also write the snapshot to DIR/<host>-<UTC timestamp>.json
  -w PERCENT  disk-use warning threshold (default $disk_warn)
  -h          show this help
EOF
}

log() { printf '%s: %s\n' "$SCRIPT_NAME" "$*" >&2; }   # diagnostics never pollute stdout

need() {
  command -v "$1" >/dev/null 2>&1 || { log "missing dependency: $1"; exit 2; }
}

have() { command -v "$1" >/dev/null 2>&1; }

while getopts ':o:w:h' opt; do
  case $opt in
    o) out_dir=$OPTARG ;;
    w) disk_warn=$OPTARG ;;
    h) usage; exit 0 ;;
    :) log "-$OPTARG needs a value"; usage >&2; exit 2 ;;
    *) log "unknown option -$OPTARG"; usage >&2; exit 2 ;;
  esac
done
if ! [[ $disk_warn =~ ^[0-9]{1,3}$ ]] || (( disk_warn > 100 )); then
  log "-w must be 0-100"; exit 2
fi
[[ $(uname -s) == Linux ]] || { log "this snapshot reads /proc and is Linux-only"; exit 2; }
need jq
need df

# --- collectors: each prints one JSON value on stdout ----------------------------

collect_identity() {
  local os_name="unknown"
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091  # os-release is a standard, sourceable key=value file
    os_name=$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-$NAME}")
  fi
  jq -n --arg host "$(hostname)" --arg os "$os_name" --arg kernel "$(uname -r)" \
        --arg arch "$(uname -m)" \
        '{hostname: $host, os: $os, kernel: $kernel, arch: $arch}'
}

collect_uptime() {
  local up load1 load5 load15 _
  # /proc files are space-separated; the script-wide IFS is newline/tab only,
  # so set IFS just for these reads.
  IFS=' ' read -r up _ < /proc/uptime
  IFS=' ' read -r load1 load5 load15 _ < /proc/loadavg
  jq -n --argjson up "${up%.*}" --argjson l1 "$load1" --argjson l5 "$load5" \
        --argjson l15 "$load15" --argjson cpus "$(nproc)" \
        '{uptime_seconds: $up, load: [$l1, $l5, $l15], cpus: $cpus}'
}

collect_memory() {
  # /proc/meminfo values are kB. MemAvailable is the kernel's own estimate.
  awk '/^(MemTotal|MemAvailable|SwapTotal|SwapFree):/ {gsub(":","",$1); printf "%s %s\n", $1, $2}' \
      /proc/meminfo |
    jq -R -s 'split("\n") | map(select(length>0) | split(" ") | {(.[0]): (.[1]|tonumber)}) | add
              | {total_kb: .MemTotal, available_kb: .MemAvailable,
                 swap_total_kb: .SwapTotal, swap_free_kb: .SwapFree,
                 used_percent: (if .MemTotal > 0 then ((1 - .MemAvailable / .MemTotal) * 100 | floor) else null end)}'
}

collect_disks() {
  # -P = POSIX format (one line per filesystem); -x skips pseudo filesystems.
  df -P -k -x tmpfs -x devtmpfs -x overlay -x squashfs 2>/dev/null | tail -n +2 |
    awk '{gsub("%","",$5); printf "%s\t%s\t%s\t%s\n", $6, $2, $4, $5}' |
    jq -R -s --argjson warn "$disk_warn" '
      split("\n") | map(select(length>0) | split("\t")
        | {mount: .[0], size_kb: (.[1]|tonumber), avail_kb: (.[2]|tonumber), used_percent: (.[3]|tonumber)}
        | .warn = (.used_percent >= $warn))'
}

collect_listeners() {
  if ! have ss; then echo '{"available": false}'; return; fi
  # -H no header, -l listening, -n numeric, -t/-u tcp/udp. No -p: process names need root
  # and this script should give the same answer for any user.
  ss -Hlntu 2>/dev/null |
    awk '{printf "%s\t%s\n", $1, $5}' |
    jq -R -s 'split("\n") | map(select(length>0) | split("\t") | {proto: .[0], local: .[1]})
              | unique | {available: true, sockets: .}'
}

collect_failed_units() {
  if ! have systemctl || [[ ! -d /run/systemd/system ]]; then echo '{"available": false}'; return; fi
  systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' |
    jq -R -s 'split("\n") | map(select(length>0)) | {available: true, units: .}'
}

collect_updates() {
  local count="null" source="none"
  if have apt-get; then
    # Simulation only (-s): reads cached package lists, installs nothing.
    count=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst ' || true)
    source="apt-get -s upgrade (cached lists; may be stale)"
  elif have dnf; then
    count=$(dnf -q --cacheonly check-update 2>/dev/null | grep -cE '^[[:alnum:]]' || true)
    source="dnf --cacheonly check-update"
  fi
  jq -n --argjson c "$count" --arg s "$source" '{pending: $c, source: $s}'
}

# --- assemble ----------------------------------------------------------------------

timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
reboot_required=false
[[ -e /var/run/reboot-required ]] && reboot_required=true

snapshot=$(jq -n \
  --argjson schema "$SCHEMA_VERSION" --arg ts "$timestamp" \
  --argjson identity "$(collect_identity)" --argjson uptime "$(collect_uptime)" \
  --argjson memory "$(collect_memory)" --argjson disks "$(collect_disks)" \
  --argjson listeners "$(collect_listeners)" --argjson failed "$(collect_failed_units)" \
  --argjson updates "$(collect_updates)" --argjson reboot "$reboot_required" \
  '{schema_version: $schema, collected_utc: $ts, identity: $identity, uptime: $uptime,
    memory: $memory, disks: $disks, listeners: $listeners, failed_units: $failed,
    updates: $updates, reboot_required: $reboot}
   | .warnings = ([.disks[] | select(.warn) | "disk \(.mount) at \(.used_percent)%"]
                  + ((.failed_units.units // []) | map("failed unit \(.)"))
                  + (if .reboot_required then ["reboot required"] else [] end))')

printf '%s\n' "$snapshot"

if [[ -n $out_dir ]]; then
  mkdir -p -- "$out_dir"
  host=$(hostname)
  file="$out_dir/${host//[^A-Za-z0-9._-]/_}-${timestamp//:/}.json"
  tmp=$(mktemp "$out_dir/.snapshot.XXXXXX")
  trap 'rm -f -- "$tmp"' EXIT          # remove the partial file if anything below fails
  printf '%s\n' "$snapshot" > "$tmp"
  mv -- "$tmp" "$file"
  trap - EXIT
  log "saved $file"
fi

if [[ $(jq '.warnings | length' <<<"$snapshot") -gt 0 ]]; then
  jq -r '.warnings[] | "warning: " + .' <<<"$snapshot" >&2
  exit 1
fi

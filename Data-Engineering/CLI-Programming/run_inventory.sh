#!/usr/bin/env bash
# Explicitly stage producer output. Never run the consumer if validation failed.
set -euo pipefail

if (( $# != 1 )); then
  printf 'usage: %s INVENTORY.csv\n' "$0" >&2
  exit 2
fi
for cmd in python3 node mktemp; do
  if ! command -v "$cmd" >/dev/null; then
    printf 'required command not found: %s\n' "$cmd" >&2
    exit 1
  fi
done

here=$(cd -- "$(dirname -- "$0")" && pwd)
umask 077
stage=$(mktemp)
trap 'rm -f -- "$stage"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
python3 "$here/offline_records.py" inventory -- "$1" > "$stage"
node "$here/backup_summary.mjs" < "$stage"

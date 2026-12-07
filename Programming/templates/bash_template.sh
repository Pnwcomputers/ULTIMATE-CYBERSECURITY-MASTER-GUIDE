#!/usr/bin/env bash
# TEMPLATE: <one-line purpose>
#
# Copy this file, rename it, then replace every TODO. Keep the structure:
# strict mode -> usage -> argument parsing -> dependency checks -> work -> exit code.
#
# Usage: ./bash_template.sh [-n] [-v] [-o OUTPUT] INPUT...
# Exit:  0 success | 1 runtime failure | 2 usage error

set -Eeuo pipefail          # stop on errors, unset variables and failed pipeline stages
IFS=$'\n\t'                 # do not split words on spaces in unquoted expansions
umask 077                   # files we create are private by default

readonly SCRIPT_NAME=${0##*/}
# Folder this script lives in, for loading helpers: source "$SCRIPT_DIR/lib.sh"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly SCRIPT_DIR
export SCRIPT_DIR

dry_run=false
verbose=false
output=""
tmp_dir=""

usage() {
  cat <<EOF
Usage: $SCRIPT_NAME [-n] [-v] [-o OUTPUT] INPUT...
  -n         dry run: show what would happen, change nothing
  -v         verbose diagnostics on stderr
  -o OUTPUT  write results to OUTPUT instead of stdout
  -h         help
EOF
}

log()   { printf '%s [%s] %s\n' "$(date -u +%H:%M:%SZ)" "$SCRIPT_NAME" "$*" >&2; }
debug() { [[ $verbose == true ]] && log "debug: $*"; return 0; }
die()   { log "error: $*"; exit 1; }

cleanup() {
  # Runs on every exit path (success, error, Ctrl-C). Only remove what we created.
  [[ -n $tmp_dir && -d $tmp_dir ]] && rm -rf -- "$tmp_dir"
  return 0
}
trap cleanup EXIT
trap 'log "error on line $LINENO: $BASH_COMMAND"' ERR

require() {
  local cmd
  for cmd in "$@"; do
    command -v "$cmd" >/dev/null 2>&1 || die "missing dependency: $cmd"
  done
}

run() {
  # Execute a command, or just print it in dry-run mode. Pass arguments, not a string.
  if [[ $dry_run == true ]]; then
    printf 'DRY-RUN:'; printf ' %q' "$@"; printf '\n'
  else
    "$@"
  fi
}

parse_args() {
  local opt
  while getopts ':nvo:h' opt; do
    case $opt in
      n) dry_run=true ;;
      v) verbose=true ;;
      o) output=$OPTARG ;;
      h) usage; exit 0 ;;
      :) log "-$OPTARG needs a value"; usage >&2; exit 2 ;;
      *) log "unknown option -$OPTARG"; usage >&2; exit 2 ;;
    esac
  done
  shift $((OPTIND - 1))
  (( $# > 0 )) || { usage >&2; exit 2; }
  inputs=("$@")
}

process_one() {
  local input=$1
  [[ -r $input ]] || die "cannot read $input"
  debug "processing $input"
  # TODO: real work. Example: count lines without loading the file into a variable.
  printf '%s\t%s\n' "$input" "$(wc -l < "$input")"
}

main() {
  parse_args "$@"
  require wc date            # TODO: list real dependencies
  tmp_dir=$(mktemp -d)       # private scratch space, removed by cleanup()

  local results="$tmp_dir/results.tsv" input
  for input in "${inputs[@]}"; do
    process_one "$input" >> "$results"
  done

  if [[ -n $output ]]; then
    # Write to a temp file then rename, so readers never see a half-written file.
    run cp -- "$results" "$output.tmp"
    run mv -- "$output.tmp" "$output"
    if [[ $dry_run == true ]]; then log "dry run: would write $output"; else log "wrote $output"; fi
  else
    cat -- "$results"
  fi
}

main "$@"

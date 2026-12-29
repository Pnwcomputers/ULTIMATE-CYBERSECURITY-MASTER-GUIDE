#!/bin/bash
# License: MIT, Copyright (c) 2024 Dolev Farhi. Copied from Black Hat Bash (ch01/ping_with_arguments.sh); see NOTICE.md.

# This script will ping any address provided as an argument.

SCRIPT_NAME="${0}"
TARGET="${1}"

echo "Running the script ${SCRIPT_NAME}..."
echo "Pinging the target: ${TARGET}..."
ping "${TARGET}"

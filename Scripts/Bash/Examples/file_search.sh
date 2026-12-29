#!/bin/bash
# License: MIT, Copyright (c) 2024 Dolev Farhi. Copied from Black Hat Bash (ch02/test_if_file_exists.sh); see NOTICE.md.

# File Search Example

FILENAME="flow_control_with_if.txt"

if [[ -f "${FILENAME}" ]]; then
  echo "${FILENAME} already exists."
  exit 1
else
  touch "${FILENAME}"
fi

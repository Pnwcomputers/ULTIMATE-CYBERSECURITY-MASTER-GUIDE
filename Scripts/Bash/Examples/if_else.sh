#!/bin/bash
# License: MIT, Copyright (c) 2024 Dolev Farhi. Copied from Black Hat Bash (ch02/if_elif.sh); see NOTICE.md.

# IF-ELSE-IF Loop Example
# Usage: ./if_else_if.sh <file_or_directory>

USER_INPUT="${1}"

# Check if the user provided an argument
if [[ -z "${USER_INPUT}" ]]; then
  echo "You must provide an argument!"
  exit 1
fi

# Check if the argument is of type file or directory
if [[ -f "${USER_INPUT}" ]]; then
 echo "${USER_INPUT} is a file."
elif [[ -d "${USER_INPUT}" ]]; then
  echo "${USER_INPUT} is a directory."
else
  echo "${USER_INPUT} is not a file or a directory."
fi

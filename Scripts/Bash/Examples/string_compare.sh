#!/bin/bash
# License: MIT, Copyright (c) 2024 Dolev Farhi. Copied from Black Hat Bash (ch02/string_comparison.sh); see NOTICE.md.

# String Comparison Example

VARIABLE_ONE="nostarch"
VARIABLE_TWO="nostarch"

# Test that the two variables are equal
if [[ "${VARIABLE_ONE}" == "${VARIABLE_TWO}" ]]; then
  echo "They are equal!"
else
  echo "They are not equal!"
fi

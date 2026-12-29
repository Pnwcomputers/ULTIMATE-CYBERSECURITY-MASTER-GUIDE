#!/bin/bash
# License: MIT, Copyright (c) 2024 Dolev Farhi. Copied from Black Hat Bash (ch01/local_scope_variable.sh); see NOTICE.md.

# Local Scope Variable Example

PUBLISHER="No Starch Press"

print_name(){
  local name
  name="Black Hat Bash"
  echo "${name} by ${PUBLISHER}"
}

print_name

echo "Variable ${name} will not be printed here because it is a local variable."

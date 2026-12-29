#!/bin/bash
# License: MIT, Copyright (c) 2024 Dolev Farhi. Adapted from Black Hat Bash (ch09/gtfobins_search.sh); see NOTICE.md.
GTFOBINS_PATH="https://raw.githubusercontent.com/GTFOBins/GTFOBins.github.io/master/_gtfobins"
# Upstream entries in _gtfobins/ have no file extension (the former <name>.md files were renamed).

while read -r binary; do
  echo "Searching for ${binary}..."
  result=$(curl --fail -s -X GET "${GTFOBINS_PATH}/${binary}")
  
  if echo "${result}" | grep -q "functions:"; then
    echo "OK: Binary information was found for ${binary}:"
    echo "${result}"
  fi
done < <(find /usr/sbin /usr/bin -perm -4000  -printf "%f\n")

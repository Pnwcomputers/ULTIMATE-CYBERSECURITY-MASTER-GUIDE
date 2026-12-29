#!/bin/bash
# License: MIT, Copyright (c) 2024 Dolev Farhi. Copied from Black Hat Bash (ch11/port_scan_etc_services.sh); see NOTICE.md.
TARGETS=("$@")

print_help(){
  echo "Usage: ${0} <LIST OF IPS>"
  echo "${0} 10.1.0.1 10.1.0.2 10.1.0.3"
}

if [[ ${#TARGETS[@]} -eq 0 ]]; then
  echo "Must provide one or more IP addresses!"
  print_help
  exit 1
fi

# The "Connected to" match expects Nmap's ncat installed as nc. netcat-traditional
# (Kali's default nc) and netcat-openbsd print different messages, so no port is reported.
for target in "${TARGETS[@]}"; do 
  while read -r port; do
    if timeout 1 nc -i 1 "${target}" -v "${port}" 2>&1 | grep -q "Connected to"; then
      echo "IP: ${target}"
      echo "Port: ${port}"
      echo "Service: $(grep -w "${port}/tcp" /etc/services | awk '{print $1}')" 
    fi
  done < <(grep "/tcp" /etc/services | awk '{print $2}' | tr -d '/tcp')
done

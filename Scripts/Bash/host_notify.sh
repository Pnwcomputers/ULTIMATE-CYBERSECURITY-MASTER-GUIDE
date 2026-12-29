#!/bin/bash
# License: MIT, Copyright (c) 2024 Dolev Farhi. Adapted from Black Hat Bash (ch04/host_monitor_notification.sh); see NOTICE.md.

# sends a notification upon new host discovery
KNOWN_HOSTS="172-16-10-hosts.txt"
# Lab defaults: set NETWORK/INTERFACE to a network you own or are authorized to scan,
# and the addresses below to your own mailboxes (example.com is a reserved name).
NETWORK="172.16.10.0/24"
INTERFACE="br_public"
FROM_ADDR="kali@example.com"
TO_ADDR="security@example.com"

while true; do 
  echo "Performing an ARP scan against ${NETWORK}..."
  sudo arp-scan -x -I ${INTERFACE} ${NETWORK} | while read -r line; do
    host=$(echo "${line}" | awk '{print $1}')
    if ! grep -q "${host}" "${KNOWN_HOSTS}"; then
      echo "Found a new host: ${host}!"
      echo "${host}" >> "${KNOWN_HOSTS}"
      sendemail -f "${FROM_ADDR}" \
        -t "${TO_ADDR}" \
        -u "ARP Scan Notification" \
        -m "A new host was found: ${host}"
    fi
  done 
  sleep 10
done

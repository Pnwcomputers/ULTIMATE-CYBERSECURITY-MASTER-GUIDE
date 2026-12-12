#!/usr/bin/env bash
# Routed two-subnet practice lab built from Linux network namespaces.
#
#   pc1 (192.0.2.10) --- r1 --- pc2 (198.51.100.10)
#
# Everything lives in three namespaces named nclab-*. Both ends of every veth
# pair are created inside those namespaces, so no lab interface, address,
# route or firewall rule is added to the host's own network namespace, and
# the lab has no path to any real network.
#
# Usage: sudo ./lab.sh up | test | status | down
#        sudo ./lab.sh exec <pc1|r1|pc2> <command...>
set -euo pipefail

PREFIX="nclab"
NS_PC1="${PREFIX}-pc1"
NS_R1="${PREFIX}-r1"
NS_PC2="${PREFIX}-pc2"
ALL_NS=("$NS_PC1" "$NS_R1" "$NS_PC2")

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

need_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root (for example with sudo): network namespaces need CAP_SYS_ADMIN." >&2
    exit 1
  fi
  if ! command -v ip >/dev/null 2>&1; then
    echo "The iproute2 'ip' command is required." >&2
    exit 1
  fi
}

ns_exists() {
  ip netns list | awk '{print $1}' | grep -qx -- "$1"
}

lab_up() {
  need_root
  local ns
  for ns in "${ALL_NS[@]}"; do
    if ns_exists "$ns"; then
      echo "Namespace $ns already exists. Run '$0 down' first if it is this lab's." >&2
      exit 1
    fi
  done

  for ns in "${ALL_NS[@]}"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
  done

  # Each veth pair is created with one end in r1 and the peer directly in
  # the host namespace it serves.
  ip -n "$NS_R1" link add eth0 type veth peer name eth0 netns "$NS_PC1"
  ip -n "$NS_R1" link add eth1 type veth peer name eth0 netns "$NS_PC2"

  ip -n "$NS_R1" address add 192.0.2.1/24 dev eth0
  ip -n "$NS_R1" address add 2001:db8:1::1/64 dev eth0 nodad
  ip -n "$NS_R1" address add 198.51.100.1/24 dev eth1
  ip -n "$NS_R1" address add 2001:db8:2::1/64 dev eth1 nodad
  ip -n "$NS_R1" link set eth0 up
  ip -n "$NS_R1" link set eth1 up
  ip netns exec "$NS_R1" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "$NS_R1" sysctl -q -w net.ipv6.conf.all.forwarding=1

  ip -n "$NS_PC1" address add 192.0.2.10/24 dev eth0
  ip -n "$NS_PC1" address add 2001:db8:1::10/64 dev eth0 nodad
  ip -n "$NS_PC1" link set eth0 up
  ip -n "$NS_PC1" route add default via 192.0.2.1
  ip -n "$NS_PC1" -6 route add default via 2001:db8:1::1

  ip -n "$NS_PC2" address add 198.51.100.10/24 dev eth0
  ip -n "$NS_PC2" address add 2001:db8:2::10/64 dev eth0 nodad
  ip -n "$NS_PC2" link set eth0 up
  ip -n "$NS_PC2" route add default via 198.51.100.1
  ip -n "$NS_PC2" -6 route add default via 2001:db8:2::1

  echo "Lab is up: ${ALL_NS[*]}"
}

lab_down() {
  need_root
  local ns
  for ns in "${ALL_NS[@]}"; do
    if ns_exists "$ns"; then
      # Deleting a namespace destroys the veth ends inside it.
      ip netns del "$ns"
      echo "Removed $ns"
    fi
  done
}

lab_status() {
  need_root
  local ns
  for ns in "${ALL_NS[@]}"; do
    if ns_exists "$ns"; then
      echo "== $ns"
      ip -n "$ns" -brief address show
      ip -n "$ns" route show
    else
      echo "== $ns (absent)"
    fi
  done
}

check() {
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "PASS  $label"
  else
    echo "FAIL  $label"
    FAILED=1
  fi
}

lab_test() {
  need_root
  local ns
  for ns in "${ALL_NS[@]}"; do
    if ! ns_exists "$ns"; then
      echo "Namespace $ns is missing. Run '$0 up' first." >&2
      exit 1
    fi
  done
  FAILED=0
  check "pc1 reaches its gateway"          ip netns exec "$NS_PC1" ping -c 2 -W 2 192.0.2.1
  check "pc1 reaches pc2 through r1"       ip netns exec "$NS_PC1" ping -c 2 -W 2 198.51.100.10
  check "pc2 reaches pc1 through r1"       ip netns exec "$NS_PC2" ping -c 2 -W 2 192.0.2.10
  check "pc1 reaches pc2 over IPv6"        ip netns exec "$NS_PC1" ping -6 -c 2 -W 2 2001:db8:2::10
  check "full-size packet passes unfragmented" \
    ip netns exec "$NS_PC1" ping -M "do" -s 1472 -c 2 -W 2 198.51.100.10
  # Isolation: a host namespace must hold exactly lo and eth0, nothing else.
  check "pc1 has only lo and eth0" \
    test "$(ip -n "$NS_PC1" -o link show | wc -l)" -eq 2
  check "pc2 has only lo and eth0" \
    test "$(ip -n "$NS_PC2" -o link show | wc -l)" -eq 2
  check "r1 has only lo, eth0 and eth1" \
    test "$(ip -n "$NS_R1" -o link show | wc -l)" -eq 3
  if [ "$FAILED" -ne 0 ]; then
    echo "One or more checks failed." >&2
    exit 1
  fi
  echo "All checks passed."
}

lab_exec() {
  need_root
  local ns node="${1:-}"
  shift || true
  case "$node" in
    pc1) ns="$NS_PC1" ;;
    r1) ns="$NS_R1" ;;
    pc2) ns="$NS_PC2" ;;
    *) echo "Node must be one of: pc1, r1, pc2" >&2; exit 2 ;;
  esac
  if [ "$#" -eq 0 ]; then
    echo "Give a command to run inside $node." >&2
    exit 2
  fi
  ip netns exec "$ns" "$@"
}

case "${1:-}" in
  up) lab_up ;;
  down) lab_down ;;
  status) lab_status ;;
  test) lab_test ;;
  exec) shift; lab_exec "$@" ;;
  -h|--help|help) usage ;;
  *) usage >&2; exit 2 ;;
esac

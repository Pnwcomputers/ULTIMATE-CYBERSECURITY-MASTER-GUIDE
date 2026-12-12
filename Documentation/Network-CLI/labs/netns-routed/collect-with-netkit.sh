#!/usr/bin/env bash
# Collect a real snapshot from the namespace lab's router with netkit.
#
#   pc1 (192.0.2.10)  --ssh-->  r1 (192.0.2.1)
#
# The netkit collector is otherwise tested only against mocks. This harness
# points it at a real OpenSSH server and a real Linux router: an sshd started
# inside the r1 namespace, listening on the lab address only, reached from
# inside the pc1 namespace. Nothing listens in the host's own namespace and
# nothing outside the lab is contacted.
#
# What it creates, all removed on exit: a temporary directory in $HOME holding a
# throwaway host key, client key and authorized_keys file; one sshd process;
# one ssh-agent; one line in the invoking user's ~/.ssh/known_hosts.
#
# Run on a disposable machine, as a normal user who can use sudo, with the
# lab already up:
#
#   sudo ./lab.sh up
#   ./collect-with-netkit.sh
#   sudo ./lab.sh down
#
# Needs: openssh-server, openssh-client, python3, and this repository.
set -euo pipefail

ROUTER_ADDRESS="192.0.2.1"
NS_PC1="nclab-pc1"
NS_R1="nclab-r1"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLKIT="$(cd "$HERE/../../toolkit" && pwd)"
ME="$(id -un)"

if [ "$(id -u)" -eq 0 ]; then
  echo "Run as a normal user; the script uses sudo only where it must." >&2
  exit 1
fi
for tool in sudo ssh ssh-keygen ssh-agent ssh-add python3 ip; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Missing required tool: $tool" >&2
    exit 1
  fi
done
SSHD="$(command -v sshd || true)"
[ -n "$SSHD" ] || SSHD="/usr/sbin/sshd"
if [ ! -x "$SSHD" ]; then
  echo "Missing required tool: sshd (package openssh-server)" >&2
  exit 1
fi
for ns in "$NS_PC1" "$NS_R1"; do
  if ! sudo ip netns list | awk '{print $1}' | grep -qx -- "$ns"; then
    echo "Namespace $ns not found. Start the lab first: sudo ./lab.sh up" >&2
    exit 1
  fi
done

# Under the home directory, not /tmp: sshd refuses an authorized_keys file
# whose path includes a world-writable directory.
WORK="$(mktemp -d "$HOME/.nclab-collect.XXXXXX")"
KNOWN_HOSTS="$HOME/.ssh/known_hosts"
AGENT_PID=""

cleanup() {
  local status=$?
  if [ -f "$WORK/sshd.pid" ]; then
    sudo kill "$(sudo cat "$WORK/sshd.pid")" 2>/dev/null || true
  fi
  if [ -n "$AGENT_PID" ]; then
    kill "$AGENT_PID" 2>/dev/null || true
  fi
  if [ -f "$KNOWN_HOSTS" ]; then
    ssh-keygen -q -R "$ROUTER_ADDRESS" -f "$KNOWN_HOSTS" >/dev/null 2>&1 || true
    rm -f "$KNOWN_HOSTS.old"
  fi
  sudo rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

# Throwaway keys. They never leave the temporary directory.
ssh-keygen -q -t ed25519 -N '' -C nclab-host -f "$WORK/host_key"
ssh-keygen -q -t ed25519 -N '' -C nclab-client -f "$WORK/client_key"
cp "$WORK/client_key.pub" "$WORK/authorized_keys"
chmod 0600 "$WORK/authorized_keys"
sudo chown root:root "$WORK/host_key"

# sshd inside the router namespace, bound to the lab address only.
sudo mkdir -p /run/sshd
sudo ip netns exec "$NS_R1" "$SSHD" -f /dev/null \
  -o "ListenAddress=$ROUTER_ADDRESS" \
  -o "Port=22" \
  -o "HostKey=$WORK/host_key" \
  -o "PidFile=$WORK/sshd.pid" \
  -o "AuthorizedKeysFile=$WORK/authorized_keys" \
  -o "AllowUsers=$ME" \
  -o "PermitRootLogin=no" \
  -o "PasswordAuthentication=no" \
  -o "KbdInteractiveAuthentication=no" \
  -o "UsePAM=yes" \
  -o "AllowTcpForwarding=no" \
  -o "X11Forwarding=no" \
  -o "LogLevel=ERROR"

# Trust exactly that host key, for exactly that address.
mkdir -p "$HOME/.ssh"
chmod 0700 "$HOME/.ssh"
printf '%s %s\n' "$ROUTER_ADDRESS" "$(cut -d' ' -f1,2 "$WORK/host_key.pub")" >> "$KNOWN_HOSTS"

# The collector takes no key path, so the key is offered through an agent.
AGENT_OUT="$(ssh-agent -s)"
AGENT_SOCK="$(printf '%s\n' "$AGENT_OUT" | sed -n 's/^SSH_AUTH_SOCK=\([^;]*\);.*/\1/p')"
AGENT_PID="$(printf '%s\n' "$AGENT_OUT" | sed -n 's/^SSH_AGENT_PID=\([^;]*\);.*/\1/p')"
SSH_AUTH_SOCK="$AGENT_SOCK" ssh-add -q "$WORK/client_key"

cat > "$WORK/inventory.json" <<'JSON'
{
  "schema": 1,
  "description": "Namespace lab router, RFC 5737 documentation address.",
  "devices": [
    {
      "name": "nclab-r1",
      "platform": "linux",
      "mgmt_address": "192.0.2.1",
      "site": "lab",
      "role": "router",
      "collection": "ssh"
    }
  ]
}
JSON

netkit_in_pc1() {
  # Run netkit inside pc1's namespace, as the invoking user, not as root.
  (cd "$TOOLKIT" && sudo ip netns exec "$NS_PC1" \
    sudo -u "$ME" env "SSH_AUTH_SOCK=$AGENT_SOCK" python3 -B -m netkit "$@")
}

echo "== Dry run (default): prints the plan, connects to nothing"
netkit_in_pc1 collect --inventory "$WORK/inventory.json" --device nclab-r1
if [ -e "$WORK/snapshots" ]; then
  echo "A dry run must not write a snapshot" >&2
  exit 1
fi

echo "== Live collection from $ROUTER_ADDRESS"
netkit_in_pc1 collect --inventory "$WORK/inventory.json" --device nclab-r1 \
  --live --out "$WORK/snapshots"

echo "== Snapshot manifest"
cat "$WORK/snapshots/nclab-r1/manifest.json"

echo "== The snapshot is complete and describes the lab router"
python3 -B - "$WORK/snapshots/nclab-r1" <<'PY'
import json
import sys
from pathlib import Path

snapshot = Path(sys.argv[1])
manifest = json.loads((snapshot / "manifest.json").read_text(encoding="utf-8"))
assert manifest["complete"] is True, manifest
assert len(manifest["outputs"]) == 6, manifest["outputs"]
routes = {r["dst"] for r in json.loads((snapshot / "ip_route.json").read_text(encoding="utf-8"))}
assert {"192.0.2.0/24", "198.51.100.0/24"} <= routes, routes
routes6 = {r["dst"] for r in json.loads((snapshot / "ip_route6.json").read_text(encoding="utf-8"))}
assert {"2001:db8:1::/64", "2001:db8:2::/64"} <= routes6, routes6
links = {l["ifname"] for l in json.loads((snapshot / "ip_link.json").read_text(encoding="utf-8"))}
assert {"lo", "eth0", "eth1"} <= links, links
print("complete snapshot: 6 outputs, both lab prefixes in IPv4 and IPv6 routes, links", sorted(links))
PY

echo "== A second collection refuses to overwrite the first"
if netkit_in_pc1 collect --inventory "$WORK/inventory.json" --device nclab-r1 \
     --live --out "$WORK/snapshots"; then
  echo "Expected a refusal to overwrite an existing snapshot" >&2
  exit 1
fi

netkit_check() {
  # netkit exits 0 for no findings, 1 for warnings or failures in the evidence
  # and 2 when it could not read or parse the evidence. Real counters can
  # legitimately produce a warning, so only 2 or worse fails this harness.
  local status=0
  (cd "$TOOLKIT" && python3 -B -m netkit "$@") || status=$?
  if [ "$status" -ge 2 ]; then
    echo "netkit $1 could not use the collected snapshot (exit $status)" >&2
    exit 1
  fi
  echo "(netkit $1 exit status $status)"
}

echo "== netkit checks on the collected snapshot"
netkit_check routes --snapshots "$WORK/snapshots" --lookup 198.51.100.10
netkit_check interfaces --snapshots "$WORK/snapshots"
netkit_check health --inventory "$WORK/inventory.json" --snapshots "$WORK/snapshots"

echo "Live collection from the lab router succeeded."

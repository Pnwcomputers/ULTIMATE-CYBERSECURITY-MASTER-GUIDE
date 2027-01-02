#!/usr/bin/env bash
# ==============================================================================
# DISCLAIMER & LEGAL NOTICE:
# This script is provided STRICTLY for authorized security testing, defense
# evaluation, and educational purposes in controlled lab environments.
# ==============================================================================
# Sets up a Legion Go running Kali with KDE Plasma. Each step asks first.
# Run: sudo bash setup.sh        Undo: see the guide, "Undo The Changes"
set -u
[ "$(id -u)" = 0 ] || { echo "Run it with sudo"; exit 1; }
FAILED=0
ask() { local a; read -rp "$1 [y/N] " a; [ "$a" = y ] || [ "$a" = Y ]; }
ok() { echo "   OK"; }
bad() { echo "   FAILED: $1"; FAILED=1; }

if ask "1) Start Bluetooth with Kali?"; then
  if systemctl enable --now bluetooth; then ok; else bad "bluetooth"; fi
fi

if command -v tailscale >/dev/null && ask "2) Start Tailscale with Kali?"; then
  if systemctl enable --now tailscaled; then ok; else bad "tailscaled"; fi
fi

if ask "3) Start SSH with Kali, with password logins allowed only over Tailscale? (keys work anywhere)"; then
  RULE=/etc/ssh/sshd_config.d/10-tailscale-passwords.conf
  if [ -e "$RULE" ]; then
    echo "   $RULE already exists, left alone"
  else
    cat > "$RULE" <<'R'
# Password logins only over Tailscale. SSH keys work from anywhere.
PasswordAuthentication no
PermitRootLogin no
Match Address 100.64.0.0/10,fd7a:115c:a1e0::/48,127.0.0.1,::1
    PasswordAuthentication yes
R
  fi
  if sshd -t && systemctl enable --now ssh && systemctl reload ssh; then ok; else rm -f "$RULE"; bad "ssh, rule removed"; fi
fi

if ask "4) Apply network and kernel hardening?"; then
  cat > /etc/sysctl.d/90-legion-go.conf <<'R'
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.tcp_syncookies = 1
kernel.kptr_restrict = 1
kernel.yama.ptrace_scope = 1
R
  if sysctl -p /etc/sysctl.d/90-legion-go.conf >/dev/null; then ok; else bad "sysctl"; fi
fi

if ask "5) Install the on-screen keyboard and field tools?"; then
  PACKAGES="plasma-keyboard python3-pyqt6 fwupd smartmontools nvme-cli lm-sensors inxi btop nvtop stress-ng fio keepassxc flameshot"
  # Stop if apt would remove anything.
  # shellcheck disable=SC2086
  if apt-get update && PLAN=$(apt-get -s install $PACKAGES) && ! grep -q '^Remv' <<<"$PLAN"; then
    # shellcheck disable=SC2086
    if apt-get install -y $PACKAGES; then ok; else bad "packages"; fi
  else
    bad "apt would remove packages or can't find one; nothing installed"
  fi
fi

echo "Listening on the network:"
ss -Htuln | awk '{print "   "$1,$5}' | grep -vE ' (127\.|\[::1\])' || echo "   nothing"
if [ "$FAILED" = 0 ]; then echo "Finished. Restart when ready."; else echo "Finished WITH ERRORS, see above."; exit 1; fi

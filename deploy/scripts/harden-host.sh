#!/usr/bin/env bash
# honeyintel - prepare a fresh Ubuntu 22.04/24.04 VPS to host the honeypot.
#
#   * moves the REAL sshd to a high port, key-only, non-root, single admin user
#   * configures ufw: deny inbound by default; allow the admin port + honeypot ports
#   * enables unattended security upgrades
#
# Read it before running it. Run as root:
#   ADMIN_USER=alice ADMIN_SSH_PORT=49222 ./harden-host.sh
#
# Keep your current SSH session open until you have verified that a NEW session
# on the new port works. Lockout protection: the script refuses to continue if
# ADMIN_USER has no authorized SSH key.

set -euo pipefail

ADMIN_USER="${ADMIN_USER:-}"
ADMIN_SSH_PORT="${ADMIN_SSH_PORT:-49222}"
HONEYPOT_PORTS="${HONEYPOT_PORTS:-22 80 23}"

die() { echo "error: $*" >&2; exit 1; }
confirm() {
  read -r -p "$1 [y/N] " reply
  [[ "${reply,,}" == "y" || "${reply,,}" == "yes" ]]
}

[[ $EUID -eq 0 ]] || die "run as root"
[[ -n "$ADMIN_USER" ]] || die "set ADMIN_USER to your (non-root) admin account"
id "$ADMIN_USER" >/dev/null 2>&1 || die "user $ADMIN_USER does not exist (adduser $ADMIN_USER && usermod -aG sudo $ADMIN_USER)"
[[ "$ADMIN_SSH_PORT" =~ ^[0-9]+$ && "$ADMIN_SSH_PORT" -ge 1024 && "$ADMIN_SSH_PORT" -le 65535 ]] || die "ADMIN_SSH_PORT must be 1024-65535"
for p in $HONEYPOT_PORTS; do [[ "$p" != "$ADMIN_SSH_PORT" ]] || die "admin port collides with a honeypot port"; done

home_dir="$(getent passwd "$ADMIN_USER" | cut -d: -f6)"
keys="$home_dir/.ssh/authorized_keys"
[[ -s "$keys" ]] || die "$keys is missing or empty - install your public key first (ssh-copy-id), or you will be locked out"

echo "== honeyintel host hardening =="
echo "   admin user     : $ADMIN_USER"
echo "   real SSH port  : $ADMIN_SSH_PORT (key-only)"
echo "   honeypot ports : $HONEYPOT_PORTS"
confirm "Proceed?" || exit 0

# --- 1. real sshd -------------------------------------------------------------
conf=/etc/ssh/sshd_config.d/00-honeyintel-admin.conf
cat > "$conf" <<EOF
# Managed by honeyintel deploy/scripts/harden-host.sh
Port $ADMIN_SSH_PORT
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowUsers $ADMIN_USER
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
# local forwarding is needed for the dashboard SSH tunnel
AllowTcpForwarding local
EOF
chmod 0644 "$conf"
sshd -t || { rm -f "$conf"; die "sshd configuration test failed; change reverted"; }

# Ubuntu 22.10+ uses socket activation, which ignores Port in sshd_config.
if systemctl is-enabled ssh.socket >/dev/null 2>&1; then
  systemctl disable --now ssh.socket
  systemctl enable ssh.service
fi

# --- 2. firewall ----------------------------------------------------------------
apt-get update -qq
apt-get install -y -qq ufw unattended-upgrades >/dev/null
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw limit "$ADMIN_SSH_PORT/tcp" comment "real sshd (admin)"
for p in $HONEYPOT_PORTS; do ufw allow "$p/tcp" comment "honeyintel sensor"; done
echo "NOTE: ports published by Docker bypass ufw (Docker manages its own chains);"
echo "      the compose file only publishes the honeypot ports and 127.0.0.1:8501."
ufw --force enable

systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service

# --- 3. automatic security updates ------------------------------------------------
dpkg-reconfigure -f noninteractive unattended-upgrades

echo
echo "Done. BEFORE closing this session, open a new terminal and run:"
echo "    ssh -p $ADMIN_SSH_PORT $ADMIN_USER@<server>"
echo "If that fails, fix it from this still-open session (rm $conf; systemctl restart ssh)."

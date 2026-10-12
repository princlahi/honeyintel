#!/usr/bin/env bash
# honeyintel - let ONE admin user download the sensor logs without a password,
# and nothing else.
#
#   sudo ADMIN_USER=alice ./deploy/scripts/setup-log-export.sh
#
# Installs export-logs.sh as a root-owned /usr/local/sbin/honeyintel-export-logs
# and a sudoers drop-in that allows ADMIN_USER to run exactly that command
# (validated with visudo before it is activated). Undo with:
#   rm /etc/sudoers.d/honeyintel-export /usr/local/sbin/honeyintel-export-logs

set -euo pipefail

ADMIN_USER="${ADMIN_USER:-}"
TARGET=/usr/local/sbin/honeyintel-export-logs
RULE_FILE=/etc/sudoers.d/honeyintel-export

[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "set ADMIN_USER to your admin login name" >&2; exit 1; }
id "$ADMIN_USER" >/dev/null 2>&1 || { echo "user $ADMIN_USER does not exist" >&2; exit 1; }

here="$(cd "$(dirname "$0")" && pwd)"
install -m 0755 -o root -g root "$here/export-logs.sh" "$TARGET"

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
echo "$ADMIN_USER ALL=(root) NOPASSWD: $TARGET" > "$tmp"
visudo -cf "$tmp" >/dev/null || { echo "sudoers rule failed validation; nothing changed" >&2; exit 1; }
install -m 0440 -o root -g root "$tmp" "$RULE_FILE"

echo "ok: $ADMIN_USER may run 'sudo $TARGET' (and nothing else) without a password"
echo "test from your PC:  ssh honeypot sudo $TARGET 0 | tar -tzf -"

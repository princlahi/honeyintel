#!/usr/bin/env bash
# honeyintel - stream the sensor event logs to stdout as a tar.gz archive.
#
# Installed by setup-log-export.sh as /usr/local/sbin/honeyintel-export-logs and
# run by your admin user via a sudoers rule that allows exactly this command
# (the Docker volume is root-only). scripts/pull-logs.* call it over SSH:
#
#   ssh honeypot sudo /usr/local/sbin/honeyintel-export-logs <since-epoch> > logs.tar.gz
#
# Only files modified after <since-epoch> are included: rotated files never
# change after rotation and the active events.jsonl is always newer, so
# repeated pulls transfer little. Overlap is harmless - ingest is idempotent.
#
# The argument is strictly validated, and sudo's env_reset means a caller cannot
# redirect it with environment variables; HONEYINTEL_LOG_DIR / COMPOSE_PROJECT
# only take effect when the script is run directly (e.g. for testing).

set -euo pipefail

since="${1:-0}"
[[ "$since" =~ ^[0-9]{1,12}$ ]] || { echo "usage: $0 [unix-epoch-seconds]" >&2; exit 2; }

if [[ -n "${HONEYINTEL_LOG_DIR:-}" ]]; then
  logs="$HONEYINTEL_LOG_DIR"
else
  logs="$(docker volume inspect -f '{{ .Mountpoint }}' "${COMPOSE_PROJECT:-honeyintel}_honey-logs")"
fi
[[ -d "$logs" ]] || { echo "log directory not found: $logs" >&2; exit 1; }

cd "$logs"
# The sensors keep appending to events.jsonl while tar reads it. tar then warns "file changed as
# we read it" and exits 1, although the archive is valid up to the size it recorded; a cut-off
# last line is left alone by ingest and picked up by the next pull. Only exit codes > 1 are errors.
status=0
find . -maxdepth 1 -type f \( -name 'events*.jsonl' -o -name 'events*.jsonl.gz' \) -newermt "@$since" -print0 \
  | tar --null --no-recursion --warning=no-file-changed -czf - -T - || status=$?
(( status <= 1 )) || exit "$status"

# One health line on stderr (pull-logs prints it), so a filling disk is noticed in time.
usage="$(df --output=pcent . 2>/dev/null | tail -n 1 | tr -dc '0-9' || true)"
if [[ -n "$usage" ]]; then
  note=""
  (( usage > 85 )) && note=" - WARNING: nearly full, lower the retention (deploy/DEPLOYMENT.md)"
  echo "server disk: ${usage}% used${note}" >&2
fi

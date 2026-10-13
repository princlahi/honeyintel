#!/usr/bin/env bash
# honeyintel - daily maintenance: compress + prune rotated logs, back up logs and database.
#
# Log rotation happens in three layers:
#   1. the sensors rotate events.jsonl by size (rotate_max_bytes / rotate_keep);
#   2. this script gzips rotated files older than a day (the engine reads .gz too;
#      re-reading them is harmless because ingest is idempotent on event_id)
#      and deletes archives older than RETENTION_DAYS;
#   3. Docker's own container logs are capped by the json-file driver options.
# Captured payload blobs (gzip, never executed) are deleted after PAYLOAD_RETENTION_DAYS.
#
# Backups: a tar.gz of the compressed logs + an online SQLite backup of the
# database, kept for BACKUP_KEEP_DAYS, optionally copied off-host with rsync.
# Backups contain personal data (IP addresses) - keep them encrypted at rest
# and access-controlled.
#
# Environment (defaults in brackets):
#   COMPOSE_PROJECT [honeyintel]   RETENTION_DAYS [90]   BACKUP_DIR [/var/backups/honeyintel]
#   BACKUP_KEEP_DAYS [14]          BACKUP_REMOTE [unset, e.g. backup@host:/srv/honeyintel/]
#   PAYLOAD_RETENTION_DAYS [= RETENTION_DAYS]
#
# Each backup archives all compressed logs, so on a sensors-only server whose logs are pulled
# elsewhere (scripts/pull-logs.*) keep BACKUP_KEEP_DAYS small - see deploy/DEPLOYMENT.md.

set -euo pipefail

PROJECT="${COMPOSE_PROJECT:-honeyintel}"
RETENTION_DAYS="${RETENTION_DAYS:-90}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/honeyintel}"
BACKUP_KEEP_DAYS="${BACKUP_KEEP_DAYS:-14}"
BACKUP_REMOTE="${BACKUP_REMOTE:-}"
PAYLOAD_RETENTION_DAYS="${PAYLOAD_RETENTION_DAYS:-$RETENTION_DAYS}"

log() { echo "$(date -u +%FT%TZ) $*"; }
volume_path() { docker volume inspect -f '{{ .Mountpoint }}' "${PROJECT}_$1"; }

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
command -v sqlite3 >/dev/null || { echo "install sqlite3 (apt-get install sqlite3)" >&2; exit 1; }

logs="$(volume_path honey-logs)"
# sensors-only servers (docker-compose.sensors.yml) have no database volume
db_dir="$(volume_path honey-db 2>/dev/null || true)"

# --- compress and prune --------------------------------------------------------
compressed=$(find "$logs" -maxdepth 1 -name 'events-*.jsonl' -mmin +1440 -print -exec gzip -9 {} \; | wc -l)
pruned=$(find "$logs" -maxdepth 1 -name 'events-*.jsonl.gz' -mtime +"$RETENTION_DAYS" -print -delete | wc -l)
log "compressed=$compressed pruned=$pruned (retention ${RETENTION_DAYS}d)"

payloads="$(volume_path honey-payloads 2>/dev/null || true)"
if [[ -n "$payloads" ]]; then
  payloads_pruned=$(find "$payloads" -type f -name '*.gz' -mtime +"$PAYLOAD_RETENTION_DAYS" -print -delete | wc -l)
  log "payload blobs pruned=$payloads_pruned (retention ${PAYLOAD_RETENTION_DAYS}d)"
fi

# --- backup ----------------------------------------------------------------------
umask 077
mkdir -p "$BACKUP_DIR"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [[ -n "$db_dir" && -f "$db_dir/honeyintel.db" ]]; then
  sqlite3 "$db_dir/honeyintel.db" ".backup '$work/honeyintel.db'"   # consistent online copy (WAL-safe)
fi
tar -C "$logs" -czf "$work/logs.tar.gz" --exclude 'events.jsonl' .
tar -C "$work" -czf "$BACKUP_DIR/honeyintel-$stamp.tar.gz" .
find "$BACKUP_DIR" -name 'honeyintel-*.tar.gz' -mtime +"$BACKUP_KEEP_DAYS" -delete
log "backup written: $BACKUP_DIR/honeyintel-$stamp.tar.gz ($(du -h "$BACKUP_DIR/honeyintel-$stamp.tar.gz" | cut -f1))"

if [[ -n "$BACKUP_REMOTE" ]]; then
  rsync -a --chmod=F600 "$BACKUP_DIR/honeyintel-$stamp.tar.gz" "$BACKUP_REMOTE"
  log "copied off-host to $BACKUP_REMOTE"
fi

# --- disk guard ----------------------------------------------------------------
usage=$(df --output=pcent "$logs" | tail -1 | tr -dc '0-9')
if (( usage > 85 )); then
  log "WARNING: disk ${usage}% full on the log volume - lower rotate_keep/RETENTION_DAYS"
fi

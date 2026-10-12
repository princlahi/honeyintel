#!/usr/bin/env bash
# Download new honeypot logs from a sensors-only server and analyse them locally.
#
#   ./scripts/pull-logs.sh                    # SSH host alias "honeypot"
#   ./scripts/pull-logs.sh --dashboard
#   ./scripts/pull-logs.sh --server myvps --full
#
# Runs the server's log-export command over SSH (only files changed since the
# last pull), unpacks them into data/vps/logs, then runs ingest, detect and a
# 7-day report. Requires key-based SSH to the server and
# deploy/scripts/setup-log-export.sh run once on it.
set -euo pipefail
cd "$(dirname "$0")/.."

server="honeypot"
data_dir="data/vps"
dashboard=0
full=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) server="${2:?--server needs a value}"; shift 2 ;;
    --data-dir) data_dir="${2:?--data-dir needs a value}"; shift 2 ;;
    --dashboard) dashboard=1; shift ;;
    --full) full=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$server" =~ ^[A-Za-z0-9._@-]+$ ]] || { echo "invalid --server value: $server" >&2; exit 2; }

hi=".venv/bin/honeyintel"
[[ -x "$hi" ]] || hi=".venv/Scripts/honeyintel.exe"
[[ -x "$hi" ]] || { echo "honeyintel is not installed yet - run ./scripts/demo.sh once (or pip install -e '.[all]')" >&2; exit 1; }

logs="$data_dir/logs"
marker="$data_dir/.last-pull"
mkdir -p "$logs"
since=0
if [[ $full -eq 0 && -f "$marker" ]]; then since="$(tr -dc '0-9' < "$marker")"; fi
started="$(date +%s)"
archive="$data_dir/pull.tar.gz"

echo "Downloading logs changed since epoch ${since:-0} from $server ..."
if ! ssh -o BatchMode=yes "$server" "sudo /usr/local/sbin/honeyintel-export-logs ${since:-0}" > "$archive"; then
  echo "download failed - check that 'ssh $server' works without a password and setup-log-export.sh ran on the server" >&2
  exit 1
fi
tar -xzf "$archive" -C "$logs"
echo "Downloaded $(du -k "$archive" | cut -f1) KB"
rm -f "$archive"
# 15 minutes of overlap absorbs clock skew between this machine and the server.
echo $((started - 900)) > "$marker"

"$hi" --data-dir "$data_dir" ingest
"$hi" --data-dir "$data_dir" detect
"$hi" --data-dir "$data_dir" report --days 7
if [[ $dashboard -eq 1 ]]; then exec "$hi" --data-dir "$data_dir" dashboard; fi

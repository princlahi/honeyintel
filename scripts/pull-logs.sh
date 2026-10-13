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
#
# If data/vps/geoip holds DB-IP Lite databases, the current month's release is
# fetched once at the start of each month (validated, then older months are
# removed). Skip that with --no-geo-update.
set -euo pipefail
cd "$(dirname "$0")/.."

server="honeypot"
data_dir="data/vps"
dashboard=0
full=0
geo_update=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) server="${2:?--server needs a value}"; shift 2 ;;
    --data-dir) data_dir="${2:?--data-dir needs a value}"; shift 2 ;;
    --dashboard) dashboard=1; shift ;;
    --full) full=1; shift ;;
    --no-geo-update) geo_update=0; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$server" =~ ^[A-Za-z0-9._@-]+$ ]] || { echo "invalid --server value: $server" >&2; exit 2; }

hi=".venv/bin/honeyintel"
[[ -x "$hi" ]] || hi=".venv/Scripts/honeyintel.exe"
[[ -x "$hi" ]] || { echo "honeyintel is not installed yet - run ./scripts/demo.sh once (or pip install -e '.[all]')" >&2; exit 1; }
py=".venv/bin/python"
[[ -x "$py" ]] || py=".venv/Scripts/python.exe"

# Keep an existing DB-IP Lite setup current (only when it is already in use and GeoLite2 is not):
# fetch the current month once, check it opens, swap it in, delete older months. A release that
# is not published yet is simply retried on the next pull.
update_dbip() {
  local geo="$data_dir/geoip" month kind name current
  [[ -d "$geo" && ! -f "$geo/GeoLite2-City.mmdb" ]] || return 0
  month="$(date -u +%Y-%m)"
  for kind in city asn; do
    current="$(find "$geo" -maxdepth 1 -name "dbip-$kind-lite-*.mmdb" | sort | tail -n 1)"
    name="dbip-$kind-lite-$month.mmdb"
    if [[ -z "$current" || -f "$geo/$name" ]]; then continue; fi
    if curl -sS -f --retry 3 --proto =https -o "$geo/$name.gz.partial" "https://download.db-ip.com/free/$name.gz" \
      && gunzip -c "$geo/$name.gz.partial" > "$geo/$name.partial" \
      && "$py" -I -c 'import maxminddb, sys; maxminddb.open_database(sys.argv[1]).close()' "$geo/$name.partial"; then
      mv -f "$geo/$name.partial" "$geo/$name"
      find "$geo" -maxdepth 1 -name "dbip-$kind-lite-*.mmdb" ! -name "$name" -delete
      echo "GeoIP: updated to $name"
    else
      echo "GeoIP: $name not available yet; keeping $(basename "$current")"
    fi
    rm -f "$geo/$name.gz.partial" "$geo/$name.partial"
  done
}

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

if [[ $geo_update -eq 1 ]]; then update_dbip; fi

"$hi" --data-dir "$data_dir" ingest
"$hi" --data-dir "$data_dir" detect
"$hi" --data-dir "$data_dir" report --days 7
if [[ $dashboard -eq 1 ]]; then exec "$hi" --data-dir "$data_dir" dashboard; fi

#!/usr/bin/env bash
# One-command local demo (Linux/macOS): creates .venv, installs honeyintel and
# starts sensors on 127.0.0.1 + the analysis loop + the dashboard.
# Nothing is exposed beyond this machine. Ctrl+C stops everything.
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python3}"
"$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 12))' || { echo "Python 3.12+ required" >&2; exit 1; }

if [[ ! -x .venv/bin/honeyintel ]]; then
  "$PYTHON" -m venv .venv
  .venv/bin/pip install --quiet --upgrade pip
  .venv/bin/pip install --quiet -e ".[all]"
fi

cat <<'EOF'
Try it from another terminal while the demo runs:
  ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 root@127.0.0.1
  curl http://127.0.0.1:8080/  &&  curl http://127.0.0.1:8080/.env
  telnet 127.0.0.1 2323
EOF
exec .venv/bin/honeyintel demo "$@"

#!/usr/bin/env bash
# WebSentry self-test: start the local demo target and scan it with all tools.
# Authorized: the demo target runs on 127.0.0.1 only.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$DIR")"
PORT="${1:-8081}"

echo "[*] Starting demo target on 127.0.0.1:$PORT ..."
python3 "$DIR/demo_target.py" "$PORT" &
DEMO_PID=$!
trap 'kill $DEMO_PID 2>/dev/null || true' EXIT
sleep 1

echo "[*] Scanning with all 53 tools ..."
python3 "$ROOT/websentry.py" "http://127.0.0.1:$PORT" \
    --authorized --tools all --delay 0.03 --threads 10 \
    --report demo-report.json

echo "[*] JSON report: $(pwd)/demo-report.json"

#!/bin/sh
# Detector side of the demo: replay the sample capture into /shared/conn.log
# and score it live, writing alerts with explanations to /shared/alerts.jsonl.
set -eu

LOG=/shared/conn.log
ALERTS=/shared/alerts.jsonl
SPEED="${REPLAY_SPEED:-10}"
MAX_GAP="${REPLAY_MAX_GAP:-0.1}"

: > "$LOG"          # start empty on every run
: > "$ALERTS"

echo "Lumen IDS demo: replaying demo/sample_conn.log (benign, portscan, dos, bruteforce) at ${SPEED}x"
echo "Open http://localhost:${LUMEN_PORT:-8000} to watch the alerts arrive."

# Give the detector a moment to load the model before the first record arrives.
lumen-replay demo/sample_conn.log "$LOG" --speed "$SPEED" --max-gap "$MAX_GAP" --start-delay 5 &

exec lumen-detect --model models/rf_window_v1.joblib --log "$LOG" \
    --follow --from-start --explain --out "$ALERTS"

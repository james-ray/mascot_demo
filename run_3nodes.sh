#!/usr/bin/env bash
# Runs the MASCOT demo as 3 separate processes (3 parties) that talk over TCP.
# Usage: ./run_3nodes.sh [extra flags, e.g. --ot endemic --cheat triple -v]
set -euo pipefail
cd "$(dirname "$0")"
go build -o mascot-demo .
ADDRS="127.0.0.1:9000,127.0.0.1:9001,127.0.0.1:9002"
mkdir -p logs
pids=()
for id in 0 1 2; do
  ./mascot-demo party --id "$id" --addrs "$ADDRS" "$@" > "logs/p$id.log" 2>&1 &
  pids+=($!)
done
status=0
for pid in "${pids[@]}"; do wait "$pid" || status=1; done
for id in 0 1 2; do
  echo "==================== P$id (logs/p$id.log) ===================="
  cat "logs/p$id.log"
done
exit $status

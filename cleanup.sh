#!/usr/bin/env bash
# cleanup.sh - remove generated keys, voters DB and signatures
# Usage: ./cleanup.sh [-y]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$SCRIPT_DIR"

FORCE="false"
if [ "${1-}" = "-y" ]; then
  FORCE="true"
fi

if [ "$FORCE" != "true" ]; then
  echo "This will remove the following files:"
  echo "  voters.json voters_signature.json ballots.json"
  echo "  election_metadata.json and any election_*.json files"
  echo "  All .pem (private/public keys), .sig (signatures) and .log files"
  echo "  Directories: voter_keys/ shares/ __pycache__/"
  echo "This will also kill the voting server if it is running."
  read -r -p "Continue? [y/N] " ans
  if [[ ! "$ans" =~ ^[Yy] ]]; then
    echo "Aborted. Use -y to skip confirmation."
    exit 1
  fi
fi

rm -f "$BASE_DIR"/voters.json \
  "$BASE_DIR"/voters_signature.json \
  "$BASE_DIR"/ballots.json \
  "$BASE_DIR"/election_metadata.json \
  "$BASE_DIR"/election_*.json \
  "$BASE_DIR"/*.pem \
  "$BASE_DIR"/*.sig \
  "$BASE_DIR"/scripts/*.txt \
  "$BASE_DIR"/*.log \
  "$BASE_DIR"/scripts/*.log || true

# Remove generated directories
rm -rf "$BASE_DIR"/voter_keys \
       "$BASE_DIR"/shares \
       "$BASE_DIR"/tallier_shares \
       "$BASE_DIR"/__pycache__ || true

# Kill the voting server if running
PIDFILE="$BASE_DIR/server.pid"
if [ -f "$PIDFILE" ]; then
  PID=$(cat "$PIDFILE" 2>/dev/null || echo "")
  # Ensure PID is non-empty and appears to be numeric before testing
  if [[ -n "$PID" && "$PID" =~ ^[0-9]+$ ]] && kill -0 "$PID" 2>/dev/null; then
    echo "Found running server with PID $PID — stopping it"
    kill "$PID" 2>/dev/null || true
    for j in $(seq 1 10); do
      if kill -0 "$PID" 2>/dev/null; then
        sleep 1
      else
        break
      fi
    done
    if kill -0 "$PID" 2>/dev/null; then
      echo "Process did not exit, sending SIGKILL"
      kill -9 "$PID" 2>/dev/null || true
    fi
    rm -f "$PIDFILE"
    echo "Server stopped"
  else
    echo "Removing stale pidfile"
    rm -f "$PIDFILE"
  fi
fi

echo "Cleanup complete."

#!/bin/sh
# Runs the API and the agent together. If either crashes, the container exits so the host restarts both,
# so the agent never sits silently offline. Without AGENT_SEED_PHRASE the API runs alone (the web app still works).
set -eu

export SHIPSAFE_API_URL="http://127.0.0.1:${PORT:-8787}"

cd /app/backend && bun src/server.ts &
api=$!

if [ -z "${AGENT_SEED_PHRASE:-}" ]; then
  echo "start.sh: AGENT_SEED_PHRASE is not set; running the API without the Fetch.ai agent" >&2
  wait "$api"
  exit 1
fi

cd /app/agent && .venv/bin/python -m shipsafe_agent.main &
agent=$!

trap 'kill "$api" "$agent" 2>/dev/null || true' INT TERM

while kill -0 "$api" 2>/dev/null && kill -0 "$agent" 2>/dev/null; do
  sleep 5
done

echo "start.sh: a process exited; stopping so the host restarts the container" >&2
kill "$api" "$agent" 2>/dev/null || true
exit 1

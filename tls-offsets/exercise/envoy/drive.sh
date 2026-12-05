#!/usr/bin/env bash
# Sends the marker through the TLS loop until the caller stops it. Same
# environment as start.sh.
set -euo pipefail
port="$(docker port "$CONTAINER" 10000/tcp | head -n1 | sed 's/.*://')"
while true; do
  body="$(curl -fsS "http://127.0.0.1:${port}/${MARKER}")"
  if [ "$body" != "$MARKER" ]; then
    echo "the loop answered '${body}' rather than the marker" >&2
    exit 1
  fi
  sleep 0.2
done

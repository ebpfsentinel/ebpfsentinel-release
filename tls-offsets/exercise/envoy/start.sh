#!/usr/bin/env bash
# Starts the image under test with a configuration that makes it speak TLS to
# itself. Called with IMAGE_REF (the image pinned by digest), CONTAINER (the
# name to give it), WORKDIR (a scratch directory) and MARKER (the cleartext the
# probe has to read).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"

# A throwaway certificate: the probe reads the cleartext either side of the
# TLS layer, so whether anything trusts this key is beside the point.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=exercise.invalid" -keyout "$WORKDIR/key.pem" -out "$WORKDIR/cert.pem" 2>/dev/null
chmod 0644 "$WORKDIR/key.pem" "$WORKDIR/cert.pem"
sed "s/@MARKER@/${MARKER}/" "$here/envoy.yaml.in" > "$WORKDIR/envoy.yaml"

docker run -d --rm --name "$CONTAINER" -p 127.0.0.1::10000 \
  -v "$WORKDIR:/etc/exercise:ro" "$IMAGE_REF" -c /etc/exercise/envoy.yaml >/dev/null

for _ in $(seq 1 60); do
  port="$(docker port "$CONTAINER" 10000/tcp 2>/dev/null | head -n1 | sed 's/.*://')"
  if [ -n "$port" ] && curl -fsS -o /dev/null "http://127.0.0.1:${port}/ready"; then
    exit 0
  fi
  sleep 1
done
echo "envoy did not answer through its own TLS loop within 60 seconds" >&2
docker logs "$CONTAINER" >&2 || true
exit 1

#!/usr/bin/env bash
set -euo pipefail

IMAGE="${IMAGE:-iot-test-services:latest}"
NAME="iot-test-services-test"
EXPECTED_FILE="expected_output.txt"
WINDOW="${WINDOW:-30}"          # seconds to keep the container alive

[[ -f $EXPECTED_FILE ]] || { echo "Missing $EXPECTED_FILE" >&2; exit 1; }

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# start container and wait
docker run -d --name "$NAME" "$IMAGE" >/dev/null
sleep "$WINDOW"
RAW_LOG=$(docker logs "$NAME")
docker stop -t 5 "$NAME" >/dev/null 2>&1 || true

# the two normalisation regexes, applied with Perl
NORMALISE='
  s/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\s+//;       # drop ILogger timestamp (yyyy-MM-ddTHH:mm:ss.fffZ)
  s/^\[[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\] //;      # drop legacy [timestamp] format
  s/^(info|warn|dbug|fail|crit):\s*\S+\[[0-9]+\]\s*//;                            # drop ILogger category prefix (info: Category[0])
  s/ V[0-9]+(\.[0-9]+){3} \[[0-9]{2}\/[0-9]{2}\/[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}\]//;  # drop version + build-date
'

# Narrow comparison to deterministic bootstrap lines from the .NET OpenVPN supervisor
FILTER='^(Starting IoT Test Services with OpenVPN...|Starting OpenVPN client...|Waiting for VPN connection...|Starting .NET services...)$'

ACTUAL=$(printf '%s\n' "$RAW_LOG"       | perl -pe "$NORMALISE" | tr -d '\r' | grep -E "$FILTER" || true)
EXPECTED=$(perl -pe "$NORMALISE" "$EXPECTED_FILE"            | tr -d '\r' | grep -E "$FILTER" || true)

# compare and report
if ! diff -u <(printf '%s\n' "$EXPECTED") <(printf '%s\n' "$ACTUAL") >/dev/null
then
  echo -e "❌ Output differs from expected!\n─── full container log ───"
  printf '%s\n' "$RAW_LOG"
  echo "─────────────────────────────────────────────────────────────"
  exit 1
fi

echo "✅ Service output matches expected."
exit 0
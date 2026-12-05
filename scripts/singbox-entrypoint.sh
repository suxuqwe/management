#!/bin/sh
set -eu
CONFIG=/etc/sing-box/config.json
LAST=""
PID=""
while true; do
  if [ ! -s "$CONFIG" ]; then sleep 2; continue; fi
  NOW="$(sha256sum "$CONFIG" | awk '{print $1}')"
  if [ "$NOW" != "$LAST" ]; then
    if ! sing-box check -c "$CONFIG"; then
      echo "sing-box config validation failed; waiting for next config update" >&2
      sleep 5
      continue
    fi
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
      kill "$PID" 2>/dev/null || true
      wait "$PID" 2>/dev/null || true
    fi
    sing-box run -c "$CONFIG" &
    PID=$!
    LAST="$NOW"
  fi
  if [ -n "$PID" ] && ! kill -0 "$PID" 2>/dev/null; then
    wait "$PID" || true
    PID=""
    LAST=""
  fi
  sleep 2
done

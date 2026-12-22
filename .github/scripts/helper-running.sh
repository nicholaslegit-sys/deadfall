#!/bin/bash
# Waits up to a minute for the installed helper to say it's running, then five seconds more: 0.9.1 says so before it sees.
set -euo pipefail
STATUS="/Library/Application Support/Deadfall/status.json"
for _ in $(seq 60); do
  pid=$(launchctl print system/local.deadfall.daemon 2>/dev/null | sed -n 's/^[[:space:]]*pid = //p' | head -1) || true
  if [ -n "$pid" ] && [ "$(plutil -extract pid raw -o - "$STATUS" 2>/dev/null)" = "$pid" ] &&
    [ "$(plutil -extract state raw -o - "$STATUS" 2>/dev/null)" = running ]; then sleep 5; echo "The helper is running."; exit 0; fi
  sleep 1
done
echo "::error::The helper didn't start watching within a minute."; cat "$STATUS" || true; exit 1

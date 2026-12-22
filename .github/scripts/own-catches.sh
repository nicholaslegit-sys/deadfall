#!/bin/bash
# Lists what Deadfall's helper caught on this CI machine, and fails if it took Deadfall's own setup for an attack on itself.
# Nothing else here touches Deadfall, so any tamper catch is one. Except missed events: a CI machine's floods are its own.
set -euo pipefail
LOG="/Library/Application Support/Deadfall/incidents.jsonl"
caught=$(sudo cat "$LOG")
echo "What the helper caught while it ran:"
jq -r '"\(.time) \(.rule) \(.action): \(.title). \(.detail)"' <<< "$caught" | cut -c1-300
own=$(jq -r 'select(.rule == "tamper" and .title != "Deadfall missed events") | "\(.action): \(.title)"' <<< "$caught")
[ -z "$own" ] || { echo "::error::Deadfall took its own setup for an attack: ${own//$'\n'/; }"; exit 1; }
